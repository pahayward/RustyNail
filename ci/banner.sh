#!/usr/bin/env bash
# Prints a block banner at the start of a pipeline step, so each stage stands
# out in the build log:  ci/banner.sh "Clippy"
set -eu
name=${1:?usage: ci/banner.sh STEP-NAME}
width=72
inner=$((width - 4))

commit=${BUILD_SOURCEVERSION:-$(git rev-parse HEAD 2>/dev/null || echo unknown)}
detail="commit ${commit:0:7} | $(date -u '+%Y-%m-%d %H:%M:%S UTC')"
title=$(printf '%s' "$name" | tr '[:lower:]' '[:upper:]' | cut -c1-$((inner - 6)))

bar() { printf '█%.0s' $(seq 1 "$width"); printf '\n'; }
row() { printf '██%-*s██\n' "$inner" "$1"; }

# Azure DevOps shows ##[section] lines highlighted in the log viewer.
echo "##[section]$name"
bar
row ""
row "   $title"
row "   $detail"
row ""
bar
