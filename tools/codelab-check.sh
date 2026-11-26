#!/usr/bin/env bash
# Renders Anchor's codelab exactly as github.com/qnx/codelabs does (claat) and
# runs that repository's own tests with the codelab added. Needs git, Go and
# Node.js (Cloud Shell has all three). Output: /tmp/codelab-check/.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ID=tpm-root-of-trust-qnx
W=/tmp/codelab-check
rm -rf "$W" && mkdir -p "$W"
git clone -q --depth 1 https://github.com/qnx/codelabs.git "$W/codelabs"
command -v claat > /dev/null || GOBIN="$W/bin" go install github.com/googlecodelabs/tools/claat@latest
CLAAT="$(command -v claat || echo "$W/bin/claat")"
cd "$W/codelabs"
mkdir -p "markdown/$ID"
cp "$ROOT/codelab/$ID/"* "markdown/$ID/"
"$CLAAT" export -f html -o docs "./markdown/$ID/$ID.md"
node generate-codelabs.js
node --test 'test/*.test.js' 2>&1 | tee "$W/tests.txt" | tail -12
grep -q "\"id\": \"$ID\"" docs/codelabs-list.js && echo "LISTED: $ID is on the landing page"
ls "docs/$ID"
