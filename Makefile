.PHONY: build debug test clippy fmt clean toolkit install-toolkit msb install-msb kernel install-kernel

build:
	cargo build --release --bin glassbox

debug:
	cargo build --bin glassbox

test:
	cargo test --workspace

clippy:
	cargo clippy --workspace --all-targets -- -D warnings

fmt:
	cargo fmt --all

# Static eBPF tracers, busybox and the boot hook into toolkit/out (needs git and docker).
toolkit:
	./toolkit/build.sh

install-toolkit: toolkit
	cargo run --release --bin glassbox -- install --skip-msb --skip-kernel --toolkit-dir toolkit/out

# The GlassBox msb (microsandbox 0.8.7 + agentd boot hook) into msb/out (needs git and docker).
msb:
	./msb/build.sh

install-msb: msb
	cargo run --release --bin glassbox -- install --skip-kernel --skip-toolkit --msb-binary msb/out/msb

# The guest kernel (libkrunfw 5.6.1 + eBPF options) into kernel/out (needs git and docker).
kernel:
	./kernel/build.sh

install-kernel: kernel
	cargo run --release --bin glassbox -- install --skip-msb --skip-toolkit --kernel-file kernel/out/libkrunfw.so.5.6.1

clean:
	cargo clean
