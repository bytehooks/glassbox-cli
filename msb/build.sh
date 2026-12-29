#!/usr/bin/env bash
# Builds the GlassBox msb into msb/out/msb: microsandbox 0.8.7 plus one patch, agentd's trusted
# boot hook (github.com/bytehooks/microsandbox, tag v0.8.7-glassbox.1; GLASSBOX.md there
# describes the patch). Capture and --read-only depend on that hook. Needs git and docker
# (about 20 minutes). Install the result with `glassbox install --msb-binary msb/out/msb`.
set -euo pipefail
cd "$(dirname "$0")"
REF=${MSB_REF:-v0.8.7-glassbox.1}
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
git -c advice.detachedHead=false clone -q --depth 1 --branch "$REF" https://github.com/bytehooks/microsandbox "$work/src"
"$work/src/scripts/glassbox-build.sh"
mkdir -p out && cp "$work/src/build/msb" out/msb
sha256sum out/msb
