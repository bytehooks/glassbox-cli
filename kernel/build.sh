#!/usr/bin/env bash
# Builds the GlassBox guest kernel into kernel/out/libkrunfw.so.5.6.1: libkrunfw 5.6.1
# (Linux 6.12.118) with the eBPF observability options, from github.com/bytehooks/libkrunfw
# tag v5.6.1-observe.2. Then checks the generated kernel config for every option GlassBox
# needs (README.md, "Guest kernel"). Needs git and docker (about 15-30 minutes).
# Install the result with `glassbox install --kernel-file kernel/out/libkrunfw.so.5.6.1`.
set -euo pipefail
cd "$(dirname "$0")"
REF=${LIBKRUNFW_REF:-v5.6.1-observe.2}
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
git -c advice.detachedHead=false clone -q --depth 1 --branch "$REF" https://github.com/bytehooks/libkrunfw "$work/src"
docker run --rm -v "$work/src":/src -w /src ubuntu:24.04 bash -c '
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq >/dev/null
  # dwarves (pahole) is required: without it CONFIG_DEBUG_INFO_BTF is silently dropped.
  apt-get install -y -qq build-essential flex bison bc libelf-dev libssl-dev python3 python3-pyelftools dwarves xz-utils cpio kmod curl >/dev/null
  make -j"$(nproc)" >build.log 2>&1 || { tail -30 build.log; exit 1; }
  missing=
  for o in BPF BPF_SYSCALL BPF_JIT BPF_EVENTS DEBUG_INFO_BTF PERF_EVENTS KPROBES KPROBE_EVENTS \
           UPROBES UPROBE_EVENTS TRACEPOINTS FTRACE FTRACE_SYSCALLS INET_DIAG INET_TCP_DIAG \
           INET_DIAG_DESTROY CGROUPS CGROUP_FREEZER VIRTIO_FS FUSE_FS; do
    grep -q "^CONFIG_$o=y" linux-*/.config || missing="$missing CONFIG_$o"
  done
  [ -z "$missing" ] || { echo "kernel config lacks:$missing"; exit 1; }
  chown -R '"$(id -u):$(id -g)"' /src'
mkdir -p out && cp "$work/src/libkrunfw.so.5.6.1" out/
sha256sum out/libkrunfw.so.5.6.1
