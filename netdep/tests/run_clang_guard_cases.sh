#!/usr/bin/env bash
# Run inside netdep. Supply a fresh evidence directory.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=${1:?usage: run_clang_guard_cases.sh NEW_OUTPUT_DIR}
mkdir "$out"
while read -r fn line callee expected; do
    python3 "$here/../clang_guard_site.py" --unit "$here/audit_guard_cases.c" \
        --function "$fn" --line "$line" --callee "$callee" --out "$out/$fn.json"
    python3 -c 'import json,sys; result=json.load(open(sys.argv[1])); sys.exit(0 if result["verdict"]==sys.argv[2] else 1)' "$out/$fn.json" "$expected"
done <<'CASES'
audit_guarded 10 fn guarded_on_explored_paths
audit_unguarded 15 audit_hook unguarded
audit_outer_only 26 ops->call unguarded
audit_both_levels 34 ops->call guarded_on_explored_paths
CASES
