#!/usr/bin/env bash
# Check the interpreter before invoking any trusted engine or action code.
set -eu

if ! command -v python3 >/dev/null 2>&1; then
    printf '%s\n' 'repo-checks: Python 3.11 or newer is required; python3 was not found.' >&2
    exit 2
fi

script_dir="${BASH_SOURCE[0]%/*}"
script_dir="$(cd -- "$script_dir" && pwd -P)"
src_dir="$(cd -- "$script_dir/../src" && pwd -P)"
python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import repo_checks; print("repo-checks: using Python %d.%d.%d" % sys.version_info[:3])' "$src_dir"
