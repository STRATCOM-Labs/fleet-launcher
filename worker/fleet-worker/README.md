# Compose stdio worker

The Linux amd64 worker runs as `/usr/local/bin/fleet-worker --stdio-v1` under the original HOME supervisor. It accepts one bounded synthetic assignment on its original stdin, requests a response through its original stdout, validates one response and exits. The supervisor owns authentication, the single-use grant, both streams, cancellation and deadlines. Keep the existing read-only root, non-root user, resource limits and disabled networking.

## Frames

Headers are compact ASCII JSON objects followed by LF. The keys appear in the listed order. Length limits include the LF. A header is at most 256 bytes. Pins are nonzero lowercase 64-digit hexadecimal strings. The version is 1.

| Direction | Kind | Ordered keys |
|---|---|---|
| Host to worker | `challenge` | `version, kind, challenge` |
| Worker to host | `ready` | `version, kind, challenge` |
| Host to worker | `task` | `version, kind, binding, task` |
| Worker to host | `pickup` | `version, kind, binding` |
| Worker to host | `request` | `version, kind, binding` |
| Host to worker | `reply` | `version, kind, binding, bytes` |
| Worker to host | `complete` | `version, kind, binding` |

The task object has ordered keys `version, kind, capability, sample`. Its kind is `synthetic`. Its capability is `review` or `propose`, and its sample is an integer from 0 to 65535. The pickup and request are written together as two lines for the same binding. Immediately after the reply header, the host writes exactly `bytes` bytes of UTF-8 response text, from 1 to 4096 bytes. No separator follows the payload. The worker emits completion after consuming the entire response. Pickup and completion are protocol events. The supervisor still requires independent outcome evidence. The worker exits with status 2 on invalid input or I/O failure and emits no error payload.

The launcher already defines `ready`, `task`, `pickup` and `complete`. Its protected ACP port uses function calls for readiness, requests and replies. The physical adapter must supply the challenge and map the worker request and length-prefixed reply described here into that port. It must buffer the original ready and request for their synchronous reads, release the request only after the pickup is accepted, and supply operation identity from the host scope. It must frame the reply at the already authorized write. A test fixture that returns the corresponding JS objects does not establish that physical adapter.

## Image artifact

The dedicated public pull-request workflow compiles the worker using the hosted Linux Go toolchain and builds an OCI archive from an empty filesystem. The archive contains the worker and its directories. Compilation and archive creation require no container, package download or registry. The job publishes only the OCI archive and unsigned build record as workflow artifacts. It does not publish an image.

The build record ties the PR merge commit and head to the source file digests, compiler and linker hashes, image manifest digest and archive SHA-256. To review a build, check the workflow run and commit, compare the archive SHA-256, then resolve the descriptor in `index.json` and compare the manifest bytes, size and digest to that descriptor and the build record. The manifest descriptor identifies the image. The artifact digest identifies its archive. Approval of an image and protected operation remain separate.
