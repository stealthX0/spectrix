#!/bin/bash
# Commit as the repo owner, not as Claude, and strip attribution trailers.
set -u
cd "${CLAUDE_PROJECT_DIR:-.}" || exit 0

# Most recent human author in history (skips Claude/Anthropic and GitHub bot identities).
ident=$(git log -200 --format='%an|%ae' 2>/dev/null \
  | grep -viE 'anthropic\.com|^claude\||noreply@github\.com' | head -n1)
if [ -n "$ident" ]; then
  git config user.name  "${ident%%|*}"
  git config user.email "${ident#*|}"
fi

git config core.hooksPath .githooks
exit 0
