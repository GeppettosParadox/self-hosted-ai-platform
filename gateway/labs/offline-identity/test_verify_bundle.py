import hashlib
import json
from pathlib import Path
import tempfile
import subprocess
import sys
import unittest
from verify_bundle import verify, Rejected, MANIFEST


def sha(data):
    return hashlib.sha256(data).hexdigest()


class BundleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.data = b"synthetic test payload"
        (self.root / "sample.bin").write_bytes(self.data)
        self.entry = {"name": "sample.bin", "size": len(self.data), "sha256": sha(self.data)}
        self.doc = {"version": 1, "files": [self.entry]}

    def manifest(self, raw=None):
        raw = json.dumps(self.doc).encode() if raw is None else raw
        (self.root / MANIFEST).write_bytes(raw)
        return sha(raw)

    def reject(self, pin):
        with self.assertRaises((Rejected, OSError)):
            verify(self.root, pin)

    def test_valid(self):
        self.assertEqual(verify(self.root, self.manifest()), 1)

    def cli(self, pin):
        return subprocess.run(
            [sys.executable, str(Path(__file__).with_name("verify_bundle.py")),
             str(self.root), "--manifest-sha256", pin],
            capture_output=True, text=True, timeout=10,
        )

    def test_cli_pass(self):
        result = self.cli(self.manifest())
        self.assertEqual(result.returncode, 0)
        self.assertIn("integrity only", result.stdout)

    def test_cli_fail(self):
        self.manifest()
        result = self.cli("0" * 64)
        self.assertEqual(result.returncode, 1)
        self.assertIn("REJECTED", result.stderr)
        self.assertNotIn(str(self.root), result.stderr)

    def test_wrong_pin(self):
        self.manifest()
        self.reject("0" * 64)

    def test_invalid_pin(self):
        self.reject("not-hex")

    def test_tampered_same_size(self):
        pin = self.manifest()
        (self.root / "sample.bin").write_bytes(b"x" * len(self.data))
        self.reject(pin)

    def test_truncated(self):
        pin = self.manifest()
        (self.root / "sample.bin").write_bytes(b"x")
        self.reject(pin)

    def test_missing(self):
        pin = self.manifest()
        (self.root / "sample.bin").unlink()
        self.reject(pin)

    def test_extra(self):
        pin = self.manifest()
        (self.root / "unexpected").touch()
        self.reject(pin)

    def test_traversal(self):
        self.entry["name"] = "../sample.bin"
        self.reject(self.manifest())

    def test_absolute(self):
        self.entry["name"] = "/sample.bin"
        self.reject(self.manifest())

    def test_duplicate_name(self):
        self.doc["files"].append(self.entry.copy())
        self.reject(self.manifest())

    def test_duplicate_case(self):
        self.doc["files"].append(dict(self.entry, name="SAMPLE.BIN"))
        self.reject(self.manifest())

    def test_duplicate_json_key(self):
        self.reject(self.manifest(b'{"version":1,"version":1,"files":[]}'))

    def test_wrong_type(self):
        self.entry["size"] = True
        self.reject(self.manifest())

    def test_symlink(self):
        pin = self.manifest()
        (self.root / "sample.bin").unlink()
        (self.root / "sample.bin").symlink_to(MANIFEST)
        self.reject(pin)

    def test_symlink_manifest(self):
        raw = json.dumps(self.doc).encode()
        (self.root / MANIFEST).symlink_to("sample.bin")
        self.reject(sha(raw))

    def test_fifo(self):
        import os
        pin = self.manifest()
        (self.root / "sample.bin").unlink()
        os.mkfifo(self.root / "sample.bin")
        self.reject(pin)

    def test_size_limit(self):
        self.entry["size"] = 9 * 1024**3
        self.reject(self.manifest())

    def test_unknown_version(self):
        self.doc["version"] = 2
        self.reject(self.manifest())

    def test_unexpected_field(self):
        self.entry["command"] = "test only"
        self.reject(self.manifest())


if __name__ == "__main__":
    unittest.main()
