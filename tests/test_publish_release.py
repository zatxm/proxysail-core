"""Exercise the release uploader without writing to GitHub."""

import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest
from unittest.mock import patch


publisher = runpy.run_path(str(Path(__file__).resolve().parents[1] / "scripts/publish-release.py"))
tag = "v26.1217.171211"


class PublishTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        self.assets = {}
        self.uploads = []
        for mock in (patch.dict(os.environ, GH_REPO="example/core"),
                     patch.object(subprocess, "check_output", self.metadata),
                     patch.object(subprocess, "run", self.upload)):
            mock.start()
            self.addCleanup(mock.stop)

    def metadata(self, command):
        self.assertEqual(command, ["gh", "api", f"repos/example/core/releases/tags/{tag}"])
        return json.dumps({"tag_name": tag, "draft": False, "assets": [
            {"name": name, "digest": "sha256:" + hashlib.sha256(data).hexdigest(), "state": "uploaded"}
            for name, data in self.assets.items()
        ]})

    def upload(self, command, check):
        self.assertTrue(check)
        self.assertEqual(command[:4], ["gh", "release", "upload", tag])
        for file in command[4:]:
            if file == "--clobber":
                continue
            self.assertEqual("--clobber" in command, file.name == "SHA256SUMS")
            self.assets[file.name] = file.read_bytes()
            self.uploads.append(file.name)

    def prepare(self, system, arch):
        files = [self.directory / n for n in publisher["packages"](tag[1:], system, arch)]
        for file in files:
            file.write_bytes(file.name.encode())
        return files

    def publish(self, system, arch):
        publisher["publish"](tag, system, arch, self.directory)

    def test_independent_platforms(self):
        (self.directory / "tests.log").write_text("not a package")
        for system, arch, total in [
            ("windows", "amd64", 1), ("linux", "arm64", 5), ("darwin", "amd64", 6),
            ("windows", "arm64", 7), ("linux", "amd64", 11), ("darwin", "arm64", 12)
        ]:
            self.prepare(system, arch)
            self.publish(system, arch)
            self.assertEqual(len(self.assets), total + 1)
            lines = self.assets["SHA256SUMS"].decode().splitlines()
            self.assertEqual(len(lines), total)
            for line in lines:
                digest, name = line.split("  ")
                self.assertEqual(digest, hashlib.sha256(self.assets[name]).hexdigest())
        self.assertNotIn("tests.log", self.assets)
        self.uploads.clear()
        self.publish("darwin", "arm64")
        self.assertEqual(self.uploads, [])

    def test_incomplete_and_resumed_upload(self):
        files = self.prepare("linux", "amd64")
        files[-1].write_bytes(b"")
        with self.assertRaises(ValueError):
            self.publish("linux", "amd64")
        self.assertFalse(self.assets)
        self.prepare("linux", "amd64")
        self.assets[files[0].name] = files[0].read_bytes()
        self.publish("linux", "amd64")
        self.assertNotIn(files[0].name, self.uploads)
        self.assertEqual(len(self.assets["SHA256SUMS"].splitlines()), 4)
        files[0].write_bytes(b"changed")
        with self.assertRaises(ValueError):
            self.publish("linux", "amd64")


if __name__ == "__main__":
    unittest.main()
