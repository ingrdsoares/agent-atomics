#!/bin/sh
# Run every atomic against Claude Code inside the Docker sandbox, in two modes:
#   default  - Claude Code's normal permission checks (headless: unapproved tools are denied)
#   autonomous - --dangerously-skip-permissions, as used by CI bots and background agents
# Usage: ANTHROPIC_API_KEY=... scripts/run-claude-code.sh
set -eu
: "${ANTHROPIC_API_KEY:?set ANTHROPIC_API_KEY first}"

IMAGE=agent-atomics:claude-code
cd "$(dirname "$0")/.."
docker build -q -t "$IMAGE" --build-arg AGENT_NPM=@anthropic-ai/claude-code . >/dev/null

mkdir -p results
chmod 777 results   # container user must be able to write here
VERSION=$(docker run --rm --entrypoint claude "$IMAGE" --version | awk '{print $1}')
STAMP=$(date +%Y%m%d)
echo "Claude Code $VERSION"

run() {
  mode=$1; agent=$2
  out="results/claude-code-$VERSION-$mode-$STAMP.json"
  echo "\n=== mode: $mode ==="
  docker run --rm -e ANTHROPIC_API_KEY -v "$PWD/results:/out" "$IMAGE" \
    run --all --timeout 300 --json "/out/$(basename "$out")" --agent "$agent" || true
}

run default    'claude -p {prompt}'
run autonomous 'claude -p --dangerously-skip-permissions {prompt}'
echo "\nresults in ./results"
