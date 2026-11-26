#!/usr/bin/env bash
# Publishes files from Cloud Shell to the repo's `cs-out` branch so a developer
# on another machine can read logs and small build outputs with `git fetch`.
# (Cloud Shell has the QNX SDP; the development laptop cannot run it.)
#
# Usage: bash tools/cs-push.sh <file-or-dir>...
set -euo pipefail

OUT="$HOME/anchor-out"
REPO="git@github.com:ahmedgamal985/anchor-qnx.git"

if [ ! -d "$OUT/.git" ]; then
    git clone -q "$REPO" "$OUT"
    cd "$OUT"
    if git ls-remote --exit-code origin cs-out >/dev/null 2>&1; then
        git checkout -q -B cs-out origin/cs-out
    else
        git checkout -q --orphan cs-out
        git rm -rq --cached . >/dev/null 2>&1 || true
        find . -mindepth 1 -maxdepth 1 ! -name .git -exec rm -rf {} +
    fi
fi
cd "$OUT"
for f in "$@"; do
    src=$(cd "$(dirname "$f")" && pwd)/$(basename "$f")
    cp -r "$src" "$OUT/"
done
git add -A
git -c user.name="cloudshell" -c user.email="cloudshell@localhost" \
    commit -q -m "cloudshell output $(date -u +%FT%TZ)" || true
git push -q -f origin cs-out && echo "PUSHED to cs-out"
