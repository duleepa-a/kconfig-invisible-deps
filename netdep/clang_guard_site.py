#!/usr/bin/env python3
"""Inspect one reviewed C callback call in the netdep Linux container.

Use --root and a kernel-relative --unit to read Kbuild's .o.cmd. --source
may be an included header. Only the temporary Clang VFS overlay is modified.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shlex
import subprocess
import tempfile


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def flags(command):
    # Preserve preprocessing, language and target options. Omit only recorded
    # dependency/output and known GCC code-generation switches.
    args = iter(shlex.split(command)[1:])
    kept, dropped = [], []
    for token in args:
        if token == '-o':
            dropped.extend((token, next(args)))
        elif token in ('-c', '-mskip-rax-setup', '-mindirect-branch-register',
                       '-fvar-tracking-assignments', '-fno-var-tracking-assignments',
                       '-fconserve-stack', '-mrecord-mcount',
                       '-mpreferred-stack-boundary=3', '-mno-fp-ret-in-387') or token.startswith(
                           ('-Wp,-MD,', '-mindirect-branch=', '--param=')) or token.endswith('.c'):
            dropped.append(token)
        else:
            kept.append(token)
    return kept, dropped


def invoke(command, cwd):
    run = subprocess.run(command, cwd=str(cwd), stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, universal_newlines=True, timeout=120)
    return run.returncode, run.stdout


def analyse(args, record):
    root = Path(args.root or '.').resolve()
    unit = (root / args.unit).resolve()
    source = (root / (args.source or args.unit)).resolve()
    opts = []
    if args.root:
        cmdfile = unit.parent / ('.' + unit.stem + '.o.cmd')
        command = cmdfile.read_text().splitlines()[0].split(' := ', 1)[1]
        opts, dropped = flags(command)
        record.update(build_command=command, omitted_flags=dropped, config_sha256=sha(root / '.config'))
    record.update(source_sha256=sha(source), clang_version=invoke([args.clang, '--version'], root)[1])
    base = [args.clang] + opts + ['--analyze', '-o', '/dev/null', '-Xclang',
                                  '-analyze-function', '-Xclang', args.function]
    def run(checker, extra=()):
        return invoke(base + ['-Xclang', '-analyzer-checker=' + checker] + list(extra) + [str(unit)], root)

    code, cfg = run('debug.DumpCFG')
    record['cfg'] = cfg
    if code or '(ENTRY)' not in cfg:
        raise ValueError('original function CFG unavailable')
    lines = source.read_text().splitlines(True)
    i = args.line - 1
    target = args.callee
    if not re.fullmatch(r'[A-Za-z_]\w*(?:->[A-Za-z_]\w*)*', target):
        raise ValueError('expected a simple callback expression')
    pattern = r'(?<![.>\w])' + re.escape(target) + r'(?=\s*\()'
    if i < 0 or i >= len(lines) or len(re.findall(pattern, lines[i])) != 1:
        raise ValueError('expected exactly one matching call on the requested line')
    # Evaluate the original callee once. Each marker is a separate CFG branch.
    probe = ('({ __auto_type __netdep_fn = (' + target + ');\n'
             'if (__netdep_fn) clang_analyzer_warnIfReached(); /* NETDEP_NONNULL */\n'
             'else clang_analyzer_warnIfReached(); /* NETDEP_NULL */\n'
             '__netdep_fn; })')
    lines[i] = re.sub(pattern, lambda _: probe, lines[i])
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        copy = tmp / source.name
        copy.write_text(''.join(lines))
        header = tmp / 'probe.h'
        header.write_text('void clang_analyzer_warnIfReached(void);\n')
        overlay = tmp / 'overlay.json'
        overlay.write_text(json.dumps({'version': 0, 'roots': [
            {'type': 'file', 'name': str(source), 'external-contents': str(copy)}]}))
        code, diag = run('debug.ExprInspection', ['-Xclang', '-analyzer-opt-analyze-headers',
                         '-Xclang', '-analyzer-display-progress',
                         '-ivfsoverlay', str(overlay), '-include', str(header)])
    record['diagnostics'] = diag
    if code:
        raise ValueError('instrumented translation unit failed')
    def reached(label):
        return bool(re.search(r'warning: REACHABLE[^\n]*\n[^\n]*' + label + r' \*/', diag))
    if reached('NETDEP_NULL'):
        return 'unguarded'
    if reached('NETDEP_NONNULL'):
        return 'guarded_on_explored_paths'
    raise ValueError('neither marker reached')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('unit', 'function', 'callee', 'out'):
        p.add_argument('--' + name, required=True)
    p.add_argument('--line', required=True, type=int)
    p.add_argument('--clang', default='clang-10')
    p.add_argument('--source')
    p.add_argument('--root')
    args = p.parse_args()
    record = dict(vars(args))
    try:
        record['verdict'] = analyse(args, record)
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        record.update(verdict='unclear', reason=str(error))
    Path(args.out).write_text(json.dumps(record, indent=2) + '\n')
    print(args.function, record['verdict'], record.get('reason', ''))


if __name__ == '__main__':
    main()
