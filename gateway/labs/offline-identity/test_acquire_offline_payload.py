import importlib.util
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("acquire_offline_payload", Path(__file__).with_name("acquire-offline-payload.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
PREFIX = m.PREFIX
MD5 = "0" * 32
PATH = "pool/main/a/abc/abc_1.0+dfsg_amd64.deb"

class PlanTests(unittest.TestCase):
    def read(self, lines, count=1):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"plan.txt"
            p.write_text("\n".join(lines), encoding="utf-8")
            return m.read_plan(p, count)
    def line(self, path=PATH, size=100):
        return f"'{PREFIX}{path}' abc.deb {size} MD5Sum:{MD5}"
    def test_valid(self):
        self.assertEqual(self.read([self.line()]), {PATH:(100,MD5)})
    def test_encoded_plus(self):
        self.assertEqual(self.read([self.line(PATH.replace("+","%2b"))]), {PATH:(100,MD5)})
    def test_duplicate(self):
        with self.assertRaises(ValueError):
            self.read([self.line(), self.line()], 2)
    def test_traversal(self):
        with self.assertRaises(ValueError):
            self.read([self.line("pool/main/a/%2e%2e/evil.deb")])
    def test_external(self):
        with self.assertRaises(ValueError):
            self.read([self.line().replace(PREFIX,"https://other.example/")])
    def test_incomplete(self):
        with self.assertRaises(ValueError):
            self.read([self.line()], 2)
    def test_zero(self):
        with self.assertRaises(ValueError):
            self.read([self.line(size=0)])
    def test_bad_hash(self):
        with self.assertRaises(ValueError):
            self.read([self.line().replace(MD5,"invalid")])
    def test_non_deb(self):
        with self.assertRaises(ValueError):
            self.read([self.line(PATH.replace(".deb",".sh"))])
    def test_payload_existing_mismatch(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/PATH
            p.parent.mkdir(parents=True)
            p.write_bytes(b"not correct")
            with self.assertRaises(ValueError):
                m.acquire(Path(d),PATH,11,"0"*64,{"archive.ubuntu.com"})
    def test_payload_existing_match(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/PATH
            p.parent.mkdir(parents=True)
            p.write_bytes(b"ok")
            self.assertEqual(m.acquire(Path(d),PATH,2,m.digest(p),{"archive.ubuntu.com"}),2)

if __name__=="__main__":
    unittest.main()
