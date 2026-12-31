#!/bin/sh
# Browser tests against a fresh server. Needs Docker, and backend/ installed in $PYTHON.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
files=${E2E_FILES:-$(mktemp -d)}
"${PYTHON:-python3}" "$here/serve.py" "$files" &
server=$!
trap 'kill $server' EXIT
docker run --rm --network host --ipc host --init \
  -e E2E_FILES=/files -e E2E_SHOTS=/e2e/shots ${E2E_DOCKER_ARGS:-} \
  -v "$here:/e2e" -v "$files:/files" -w /e2e \
  mcr.microsoft.com/playwright:v1.66.1-noble \
  npx playwright test "$@"
