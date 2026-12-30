"""Offline checks for the release comparison. No external checkout required."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import compare


class ExampleTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.rust, self.swift = (self.root / f for f in (compare.RUST, compare.SWIFT))
        for file in (self.rust, self.swift):
            file.parent.mkdir(parents=True)
        self.swift.write_bytes(b'{"pins":[]}')
        self.entry = (
            '[[package]]\nname = "zcash_client_backend"\nversion = "0.25.0"\n'
            'source = "git+https://github.com/example/repo#' + 'a' * 40 + '"\n'
        )
        self.rust.write_text(self.entry)

    def test_revision_change_with_same_version(self):
        first = compare.read_sample(self.root, "first")
        self.rust.write_text(self.entry.replace("a" * 40, "b" * 40))
        second = compare.read_sample(self.root, "second")
        self.assertEqual(first["version"], second["version"])
        self.assertNotEqual(first["source_commit"], second["source_commit"])
        self.assertEqual(second["upgrade_support"], "unverified")

    def test_no_unique_pin(self):
        for contents in ("", self.entry * 2, self.entry.replace("a" * 40, "x" * 40)):
            with self.subTest(contents=contents), self.assertRaises(ValueError):
                self.rust.write_text(contents)
                compare.read_sample(self.root, "sample")

    def test_missing_lockfile(self):
        self.swift.unlink()
        with self.assertRaises(FileNotFoundError):
            compare.read_sample(self.root, "sample")

    def test_published_metadata(self):
        rows = json.loads(Path(__file__).with_name("observations.json").read_text())["observations"]
        self.assertEqual([r["app_commit"] for r in rows], compare.APP_REVISIONS)
        self.assertEqual(len({r["swift_resolved_sha256"] for r in rows}), 1)
        self.assertEqual(len({r["source_commit"] for r in rows}), 3)
        self.assertEqual([r["version"] for r in rows], ["0.25.0", "0.25.0", "0.26.0"])
        self.assertNotEqual(rows[0]["source_repo"], rows[1]["source_repo"])
        self.assertTrue(all(r["upgrade_support"] == "unverified" for r in rows))
