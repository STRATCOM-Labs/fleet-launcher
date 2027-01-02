# OpenCode CLI image

The Linux amd64 image installs the official OpenCode 1.18.31 baseline executable. The build verifies the release archive before extraction. It selects the Linux amd64 manifest of the official Node 22.24.0 Bookworm slim image by digest. The image runs as UID and GID 65532 and defaults to `opencode acp` on stdio.

- [OpenCode release assets and SHA-256 digests](https://github.com/anomalyco/opencode/releases/expanded_assets/v1.18.31)
- [OpenCode source at the release commit](https://github.com/anomalyco/opencode/commit/014614d35b397775e5d397a490fc72368c894ec2)
- [Docker Official Image manifest](https://hub.docker.com/layers/library/node/22-slim/)

## Hosted verification

The dedicated pull-request workflow builds and runs the same image ID. It uses no external network in the test container. The local fixture provider listens only on that container's loopback interface and returns scripted model responses. OpenCode reads the sample and applies the edit with its built-in tool. A separate verifier requires the original test to fail at its expected assertion, one completed OpenCode edit, the exact new file bytes, the original project entries and test bytes, and a passing test in the same project.

The runner uses a read-only root filesystem, a non-root identity, no capabilities, no credential or host file mounts, and disposable tmpfs for the workspace and CLI state. The workflow verifies the saved image config against the tested image ID, records the source and artifact hashes, and uploads a Docker image archive, build record, and checksum manifest as CI artifacts.

## Stdio integration

Use the default `opencode acp` entrypoint with attached stdin and stdout and no TTY. The host owns the frame and byte limits, deadlines, cancellation, and independently confirmed outcome. Keep external network disabled, pull policy `never`, and the filesystem and identity restrictions active when testing the integration. The local fixture provider exists only in CI.

The native ACP entrypoint is the image's interface. Fleet's `fleet-worker --stdio-v1` path and protected host-only provider mediation remain separate integration work. The workflow records a Docker archive hash and image config ID. A deployment reference requires its own approved platform manifest and installed binding.

[OpenCode ACP documentation](https://opencode.ai/docs/cli/acp/)
