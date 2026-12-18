"""Render a saved clang_guard_site JSON as Graphviz DOT on stdout."""
import json
import re
import sys


def graph(record):
    print('digraph cfg {')
    print('label=' + json.dumps(record['function'] + ': ' + record['verdict']) + ';')
    blocks = re.split(r'^ \[(B\d+)([^\]]*)\]\s*$', record['cfg'], flags=re.M)
    for block, kind, body in zip(blocks[1::3], blocks[2::3], blocks[3::3]):
        lines = [line.strip() for line in body.splitlines()
                 if re.match(r'^\s*(\d+:|T:)', line)]
        label = '\n'.join([block + kind] + lines)
        print('{} [shape=box,label={}];'.format(block, json.dumps(label)))
        succ = re.search(r'Succs \(\d+\): ([^\n]+)', body)
        if succ:
            for dest, flag in re.findall(r'(B\d+)(\(Unreachable\))?', succ.group(1)):
                print('{} -> {}{};'.format(block, dest, ' [style=dashed]' if flag else ''))
    print('}')


if __name__ == '__main__':
    with open(sys.argv[1]) as stream:
        graph(json.load(stream))
