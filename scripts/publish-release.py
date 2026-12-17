"""Publish one tested target. The release workflow serializes manifest updates."""

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys


def packages(version, system, arch):
    machine = {"amd64": "x86_64", "arm64": "aarch64"}[arch]
    base = f"proxysail-core-{version}"
    return {
        "linux": [
            f"proxysail-core_{version}_{arch}.deb",
            f"{base}-1.{machine}.rpm",
            f"{base}-1-{machine}.pkg.tar.zst",
            f"{base}-linux-{arch}.tar.gz",
        ],
        "windows": [f"{base}-windows-{arch}.exe"],
        "darwin": [f"{base}-macos-{arch}.pkg"],
    }[system]


def assets(tag):
    path = f"repos/{os.environ['GH_REPO']}/releases/tags/{tag}"
    release = json.loads(subprocess.check_output(["gh", "api", path]))
    if release["tag_name"] != tag or release["draft"]:
        raise ValueError("Expected a published release for " + tag)
    return {a["name"]: a["digest"] for a in release["assets"] if a["state"] == "uploaded"}


def publish(tag, system, arch, directory):
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag):
        raise ValueError("Invalid release tag")
    version = tag[1:]
    files = [directory / name for name in packages(version, system, arch)]
    for file in files:
        if file.is_symlink() or not file.is_file() or not file.stat().st_size:
            raise ValueError(f"Missing or invalid package: {file}")
    expected = {p.name: "sha256:" + hashlib.sha256(p.read_bytes()).hexdigest() for p in files}

    # Resume an interrupted upload without replacing previously published binaries.
    current = assets(tag)
    for name, digest in expected.items():
        if name in current and current[name] != digest:
            raise ValueError("Refusing to overwrite a different package: " + name)
    missing = [p for p in files if p.name not in current]
    if missing:
        subprocess.run(["gh", "release", "upload", tag, *missing], check=True)
        current = assets(tag)
    if not expected.items() <= current.items():
        raise ValueError("Uploaded package digest mismatch")

    # Include all completed targets, even if another runner never started.
    names = {name for os_name in ("linux", "windows", "darwin")
             for cpu in ("amd64", "arm64") for name in packages(version, os_name, cpu)}
    lines = []
    for name in sorted(names.intersection(current)):
        digest = current[name]
        if not digest or not re.fullmatch("sha256:[0-9a-f]{64}", digest):
            raise ValueError("Missing release digest: " + name)
        lines.append(f"{digest[7:]}  {name}\n")
    data = "".join(lines).encode()
    checksum = "sha256:" + hashlib.sha256(data).hexdigest()
    if current.get("SHA256SUMS") != checksum:
        manifest = directory / "SHA256SUMS"
        manifest.write_bytes(data)
        subprocess.run(["gh", "release", "upload", tag, manifest, "--clobber"], check=True)
        if assets(tag).get("SHA256SUMS") != checksum:
            raise ValueError("Uploaded SHA256SUMS digest mismatch")


if __name__ == "__main__":
    tag, system, arch, directory = sys.argv[1:]
    publish(tag, system, arch, Path(directory))
