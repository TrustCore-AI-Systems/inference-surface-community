"""Exercise the customer artifact rather than the checkout import path."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
from scripts import build_zipapp
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "scripts" / "build_zipapp.py"


class DistributionTests(unittest.TestCase):
    def test_builder_rejects_symlinked_public_source(self):
        with tempfile.TemporaryDirectory() as directory:
            private = Path(directory) / "private.md"
            private.write_text("Private customer content\n")
            public = Path(directory) / "public.md"
            try:
                public.symlink_to(private)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks unavailable")
            with self.assertRaises(ValueError):
                build_zipapp.read_public_file(public)

    def test_builder_rejects_symlinked_source_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            private = Path(directory) / "private"
            private.mkdir()
            (private / "guide.md").write_text("Private customer content\n")
            public = Path(directory) / "public"
            try:
                public.symlink_to(private, target_is_directory=True)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks unavailable")
            with self.assertRaises(ValueError):
                build_zipapp.read_public_file(public / "guide.md")

    def test_builder_rejects_oversized_public_source(self):
        with tempfile.TemporaryDirectory() as directory:
            public = Path(directory) / "large.md"
            public.write_bytes(b"A" * 500_001)
            with self.assertRaises(ValueError):
                build_zipapp.read_public_file(public)

    def test_builder_rejects_nontext_public_source(self):
        with tempfile.TemporaryDirectory() as directory:
            public = Path(directory) / "guide.md"
            for kind, data in (("NUL", b"public\x00draft"), ("invalid UTF-8", b"public\xffdraft")):
                with self.subTest(kind=kind):
                    public.write_bytes(data)
                    with self.assertRaises(ValueError):
                        build_zipapp.read_public_file(public)

    def test_archive_is_repeatable_and_runs_outside_checkout(self):
        with tempfile.TemporaryDirectory() as directory:
            environment = os.environ.copy()
            environment.pop("PYTHONPATH", None)
            environment["PYTHONNOUSERSITE"] = "1"
            first = Path(directory) / "first.pyz"
            second = Path(directory) / "second.pyz"
            for archive in (first, second):
                build = subprocess.run(
                    [sys.executable, str(BUILD), "--output", str(archive)],
                    cwd=directory, capture_output=True, text=True, env=environment,
                )
                self.assertEqual(build.returncode, 0, build.stderr)

            self.assertEqual(first.read_bytes(), second.read_bytes())
            with zipfile.ZipFile(first) as package:
                self.assertIn("LICENSE", package.namelist())

            draft = Path(directory) / "draft.md"
            draft.write_text("Address: 192.168.10.20\n")
            result = subprocess.run(
                [sys.executable, "-I", "-S", str(first), str(draft), "--fail-on-findings"],
                cwd=directory, capture_output=True, text=True, env=environment,
            )
            self.assertEqual(result.returncode, 2, result.stderr)
            report = json.loads(result.stdout)
            self.assertEqual(report["findings"][0]["id"], "PRIVATE_IPV4")
            self.assertNotIn("192.168.10.20", result.stdout)

    def test_archive_builder_refuses_to_overwrite(self):
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / "existing.pyz"
            archive.write_bytes(b"original")
            build = subprocess.run(
                [sys.executable, str(BUILD), "--output", str(archive)],
                cwd=directory, capture_output=True, text=True,
            )
            self.assertEqual(build.returncode, 1)
            self.assertEqual(archive.read_bytes(), b"original")


if __name__ == "__main__":
    unittest.main()
