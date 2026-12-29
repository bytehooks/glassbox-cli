#!/usr/bin/env bash
# Builds the guest capture toolkit into toolkit/out/:
#   process        process tracer (exec/exit, file, network, signals)
#   sslsniff       TLS plaintext tracer (OpenSSL/GnuTLS/NSS uprobes)
#   busybox        shell, mount and coreutils for the hook
#   hook           the guest boot hook: read-only remounts, then the tracers (needs the
#                  GlassBox msb build, which runs it at boot; see msb/build.sh)
# Static (musl) so they run in any user image (Alpine, Debian/glibc, distroless).
# agentsight-musl.patch: skip the /usr/bin/bash uprobe when bash is absent, and find
# libssl without `ldconfig -p` (musl has none). Needs git and docker.
set -euo pipefail
cd "$(dirname "$0")"
SRC=${AGENTSIGHT_SRC:-https://github.com/bytehooks/agentsight.git}
REF=${AGENTSIGHT_REF:-4e1cd05}
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
git clone -q "$SRC" "$work/src" && git -C "$work/src" checkout -q "$REF"
git -C "$work/src" submodule update --init --depth 1 libbpf bpftool >/dev/null
git -C "$work/src/bpftool" submodule update --init --depth 1 >/dev/null
git -C "$work/src" apply "$PWD/agentsight-musl.patch"
sed -i 's/-lelf -lz -o/-lelf -lz -lzstd -o/' "$work/src/bpf/Makefile"   # static libelf needs zstd
mkdir -p out
docker run --rm -v "$work/src":/src -v "$PWD/out":/out -w /src/bpf alpine:3.25 sh -c '
  apk add -q clang llvm make gcc musl-dev linux-headers elfutils-dev zlib-dev zlib-static \
             zstd-dev zstd-static argp-standalone busybox-static bash git >/dev/null
  # bpftool is a build-time tool: build it dynamically first, then the tracers statically.
  make -j"$(nproc)" BPFTOOL_OUTPUT=/tmp/bpftool EXTRA_LDFLAGS=-largp /tmp/bpftool/bootstrap/bpftool >/dev/null
  make -j"$(nproc)" BPFTOOL_OUTPUT=/tmp/bpftool EXTRA_LDFLAGS="-static -largp" process sslsniff >/dev/null
  cp process sslsniff /out/ && cp /bin/busybox.static /out/busybox
  chown '"$(id -u):$(id -g)"' /out/*'
install -m 0755 hook out/hook
file out/* | cut -c1-100
