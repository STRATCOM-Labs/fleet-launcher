"""Compile the fixed stdio worker and write its scratch OCI image archive."""

import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile


SOURCE = "worker/fleet-worker/main.go"
INPUTS = (
    SOURCE,
    "worker/fleet-worker/build-image.py",
    "worker/fleet-worker/README.md",
    ".github/workflows/compose-worker-image.yml",
)
IMAGE = "application/vnd.oci.image"
ENTRYPOINT = "/usr/local/bin/fleet-worker"
BUILD_FLAGS = ("-trimpath", "-buildvcs=false", "-buildmode=exe", "-ldflags=-s -w -buildid=")


def command(*args, env=None):
    return subprocess.check_output(args, env=env)


def json_bytes(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode("utf-8") + b"\n"


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def descriptor(kind, data):
    return {"mediaType": kind, "digest": "sha256:" + sha256(data), "size": len(data)}


def add_entry(archive, name, data=None, mode=0o755):
    info = tarfile.TarInfo(name)
    info.mode = mode
    if data is None:
        info.type = tarfile.DIRTYPE
        archive.addfile(info)
    else:
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))


def package_image(binary, revision, archive_path):
    layer = io.BytesIO()
    with tarfile.open(fileobj=layer, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for directory in ("usr", "usr/local", "usr/local/bin", "work"):
            add_entry(tar, directory)
        add_entry(tar, ENTRYPOINT.removeprefix("/"), binary)
    raw_layer = layer.getvalue()
    packed_layer = gzip.compress(raw_layer, mtime=0)

    config = json_bytes({
        "architecture": "amd64",
        "os": "linux",
        "config": {
            "User": "65532:65532",
            "Entrypoint": [ENTRYPOINT],
            "Cmd": ["--stdio-v1"],
            "WorkingDir": "/work",
            "Labels": {"org.opencontainers.image.revision": revision},
        },
        "rootfs": {"type": "layers", "diff_ids": ["sha256:" + sha256(raw_layer)]},
    })
    config_ref = descriptor(IMAGE + ".config.v1+json", config)
    layer_ref = descriptor(IMAGE + ".layer.v1.tar+gzip", packed_layer)
    manifest = json_bytes({
        "schemaVersion": 2,
        "mediaType": IMAGE + ".manifest.v1+json",
        "config": config_ref,
        "layers": [layer_ref],
    })
    manifest_ref = descriptor(IMAGE + ".manifest.v1+json", manifest)
    index = json_bytes({
        "schemaVersion": 2,
        "mediaType": IMAGE + ".index.v1+json",
        "manifests": [{
            **manifest_ref,
            "platform": {"os": "linux", "architecture": "amd64"},
            "annotations": {"org.opencontainers.image.ref.name": "stdio-v1"},
        }],
    })
    with tarfile.open(archive_path, "x", format=tarfile.USTAR_FORMAT) as tar:
        add_entry(tar, "oci-layout", json_bytes({"imageLayoutVersion": "1.0.0"}), 0o644)
        add_entry(tar, "index.json", index, 0o644)
        add_entry(tar, "blobs")
        add_entry(tar, "blobs/sha256")
        for ref, data in ((config_ref, config), (layer_ref, packed_layer), (manifest_ref, manifest)):
            add_entry(tar, "blobs/sha256/" + ref["digest"].split(":", 1)[1], data, 0o644)
    return manifest_ref["digest"]


def source_materials(revision, head):
    if any(re.fullmatch(r"[a-f0-9]{40}", value) is None for value in (revision, head)):
        raise ValueError("invalid source revision")
    if command("git", "rev-parse", "HEAD").decode("ascii").strip() != revision:
        raise ValueError("checkout does not match the workflow revision")
    commit = command("git", "cat-file", "commit", revision).split(b"\n\n", 1)[0].splitlines()
    parents = [line.removeprefix(b"parent ") for line in commit if line.startswith(b"parent ")]
    if len(parents) != 2 or parents[1].decode("ascii") != head:
        raise ValueError("checkout is not the expected pull request merge commit")

    materials = {}
    for name in INPUTS:
        path = Path(name)
        if path.is_symlink() or not path.is_file():
            raise ValueError("missing build input")
        data = path.read_bytes()
        if data != command("git", "show", f"{revision}:{name}"):
            raise ValueError("build input differs from the checked commit")
        materials[name] = sha256(data)
    return materials


def main():
    revision = os.environ["GITHUB_SHA"]
    head = os.environ["PR_HEAD_SHA"]
    materials = source_materials(revision, head)
    if os.environ.get("GITHUB_RUN_ATTEMPT") != "1":
        raise ValueError("a fresh workflow run is required")
    output = Path(sys.argv[1])
    output.mkdir()
    with tempfile.TemporaryDirectory(prefix="fleet-worker-build-", dir=output.parent) as temp:
        cache = Path(temp, "go-cache")
        cache.mkdir()
        env = {
            **os.environ,
            "CGO_ENABLED": "0",
            "GO111MODULE": "off",
            "GOAMD64": "v1",
            "GOARCH": "amd64",
            "GOCACHE": str(cache),
            "GOENV": "off",
            "GOEXPERIMENT": "",
            "GOFLAGS": "",
            "GOOS": "linux",
            "GOPROXY": "off",
            "GOSUMDB": "off",
            "GOTOOLCHAIN": "local",
            "GOWORK": "off",
        }
        go_version = command("go", "env", "GOVERSION", env=env).decode("ascii").strip()
        tools = Path(command("go", "env", "GOTOOLDIR", env=env).decode().strip())
        tool_digests = {name: sha256((tools / name).read_bytes()) for name in ("compile", "link")}
        binary_path = Path(temp, "fleet-worker")
        command("go", "build", *BUILD_FLAGS, "-o", str(binary_path), SOURCE, env=env)
        binary = binary_path.read_bytes()
        if not binary.startswith(b"\x7fELF\x02\x01\x01") or binary[18:20] != b"\x3e\x00":
            raise ValueError("unexpected worker binary")
    if source_materials(revision, head) != materials:
        raise ValueError("source changed during the build")

    archive = output / "fleet-worker-linux-amd64.oci.tar"
    manifest_digest = package_image(binary, revision, archive)
    provenance = {
        "format": "fleet-worker-build/v1",
        "source": {"repository": os.environ["GITHUB_REPOSITORY"], "merge": revision, "head": head},
        "workflow": {"run": os.environ["GITHUB_RUN_ID"], "attempt": 1},
        "materials_sha256": materials,
        "toolchain": {"go": go_version, "tools_sha256": tool_digests, "build_flags": BUILD_FLAGS},
        "platform": "linux/amd64",
        "binary_sha256": sha256(binary),
        "image_manifest_digest": manifest_digest,
        "archive_sha256": sha256(archive.read_bytes()),
    }
    (output / "build-provenance.json").write_bytes(json_bytes(provenance))
    print("OCI image manifest:", manifest_digest)


if __name__ == "__main__":
    main()
