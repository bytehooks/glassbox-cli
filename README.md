# GlassBox CLI

**GlassBox** (`glassbox`) runs AI agents and untrusted commands inside local **microVM sandboxes**, and shows you everything they did. It is the open-source version of the [ByteHooks GlassBox platform](https://bytehooks.com/glassbox).

- **Egress control:** allow everything, nothing, or only the hosts you list. Rules can change while the sandbox runs.
- **File controls:** hide paths, or make them read-only.
- **Activity:** processes, file changes, connections, and HTTPS and LLM calls with token counts. Export as JSON or OpenTelemetry.
- **Pause, resume and live fork** of a running sandbox.

> **Want it hosted?** [GlassBox on the ByteHooks platform](https://platform.bytehooks.com) runs the same sandboxes in the cloud, with a console, API, SDKs and team access. No KVM host needed. See the [docs](https://docs.bytehooks.com).

## Requirements

- **Linux x86_64 with KVM.** Your user must be able to open `/dev/kvm` (`sudo usermod -aG kvm $USER`, then log in again). In a cloud VM, nested virtualization must be on.
- **The GlassBox guest kernel.** This is libkrunfw 5.6.1 with eBPF tracing enabled ([bytehooks/libkrunfw `v5.6.1-observe.2`](https://github.com/bytehooks/libkrunfw/tree/v5.6.1-observe.2)). The stock microsandbox kernel boots sandboxes, but it can't capture activity.
- **The GlassBox `msb` runtime.** This is microsandbox 0.8.7 with a boot-hook patch ([bytehooks/microsandbox `v0.8.7-glassbox.1`](https://github.com/bytehooks/microsandbox/tree/v0.8.7-glassbox.1)). A stock `msb` boots sandboxes, but without activity capture or read-only paths.
- **To build from source:** Rust 1.85 or newer, git and Docker.

`glassbox install` downloads the kernel and runtime, and `glassbox doctor` checks everything.

## Usage

```sh
# Build and set up
cargo build --release
./target/release/glassbox install --skip-toolkit   # GlassBox msb + guest kernel
make install-toolkit                               # activity capture toolkit
./target/release/glassbox doctor

# Run an agent that can only reach the Anthropic API and PyPI
glassbox run --net allowlist:api.anthropic.com,*.pypi.org python:3.12-slim -- python3 agent.py

# See what it did
glassbox activity last
glassbox net last blocked
glassbox activity last --otel-endpoint http://localhost:4318

# Long-running sandboxes
glassbox create --name dev --read-only /etc python:3.12-slim
glassbox exec dev -- python3 -V
glassbox fork dev --name dev-copy
glassbox pause dev && glassbox resume dev
glassbox ls
glassbox rm dev dev-copy
```

To build the runtime and kernel yourself instead of downloading them, run `make install-msb` and `make install-kernel`. These need Docker and take about 20 minutes each.

## License

Apache License 2.0 ([LICENSE](LICENSE)). Third-party components are listed in [NOTICE](NOTICE).
