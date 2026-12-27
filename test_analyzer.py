"""Run: py -m unittest   Hostile samples are built in memory and never loaded."""
import io
import json
import os
import pickle
import unittest
import zipfile
from collections import OrderedDict

from analyzer import DANGER, INFO, PASS, REVIEW, TORCH_MAGIC, analyze
from deps import analyze_dependencies
from hub import REPO_RE, BoundedReader, _check_url


class Evil:
    def __reduce__(self):
        return os.system, ("echo never-run",)


def check(path, data):
    return analyze(path, BoundedReader(io.BytesIO(data)), len(data))


def zipped(entries):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for name, data in entries:
            z.writestr(name, data)
    return out.getvalue()


def safetensors(header, body=b""):
    raw = json.dumps(header).encode()
    return len(raw).to_bytes(8, "little") + raw + body


class PickleTests(unittest.TestCase):
    def state(self, data, expected, path="m.pkl"):
        result = check(path, data)
        self.assertEqual(result["state"], expected, result)
        return result

    def test_evil_all_protocols(self):
        for protocol in range(6):
            with self.subTest(protocol):
                self.state(pickle.dumps({"a": [1, Evil()]}, protocol), DANGER)

    def test_benign_all_protocols(self):
        value = OrderedDict(a=[1, 2.5, "os system"], b={"x": (None, True)}, c={1, 2})
        for protocol in range(6):
            with self.subTest(protocol):
                self.state(pickle.dumps(value, protocol), PASS)

    def test_evil_hidden_in_bin(self):
        self.state(pickle.dumps(Evil(), 0), DANGER, "pytorch_model.bin")

    def test_evil_before_corruption(self):
        self.state(pickle.dumps(Evil(), 2)[:-1] + b"\xff\xff", DANGER)

    def test_names_through_memo(self):
        # Push names, memoize, drop them, then fetch them back for STACK_GLOBAL.
        self.state(b"\x80\x04\x8c\x02os\x94\x8c\x06system\x940h\x00h\x01\x93.", DANGER)

    def test_computed_name_is_flagged(self):
        self.state(b"\x80\x04N\x8c\x06system\x93.", DANGER)

    def test_dotted_name(self):
        self.state(b"\x80\x04\x8c\x05torch\x8c\x09os.system\x93.", DANGER)

    def test_unknown_global(self):
        self.state(b"\x80\x02cmylib\nThing\n.", REVIEW)

    def test_second_pickle(self):
        self.state(pickle.dumps(1) + pickle.dumps(Evil()), DANGER)

    def test_huge_length(self):
        self.state(b"\x80\x04\x8e" + (2**50).to_bytes(8, "little") + b"x", REVIEW)

    def test_legacy_torch(self):
        parts = [TORCH_MAGIC, 1001, {"little_endian": True}, OrderedDict(), ["0"]]
        raw = b"\xff" * 50
        result = self.state(b"".join(pickle.dumps(p, 2) for p in parts) + raw, PASS, "m.bin")
        self.assertIn("legacy", result["kind"])
        parts[3] = Evil()
        self.state(b"".join(pickle.dumps(p, 2) for p in parts) + raw, DANGER, "m.bin")

    def test_zip(self):
        self.state(zipped([("a/data.pkl", pickle.dumps({})), ("a/data/0", b"x")]), PASS, "m.pt")
        self.state(zipped([("a/data.pkl", pickle.dumps(Evil()))]), DANGER, "m.pt")
        self.state(zipped([("a/readme", b"x")]), REVIEW, "m.pt")
        self.state(zipped([("a/data.pkl", pickle.dumps({}))])[:-30], REVIEW, "m.pt")

    def test_other_formats(self):
        self.state(b"7z\xbc\xaf\x27\x1c" + b"x" * 20, REVIEW, "m.bin")
        self.state(b"\x02\x00\x00\x00" * 10, INFO, "weight.bin")


class OtherTests(unittest.TestCase):
    def test_disguised_pickle(self):
        for path in ("danger.dat", "config.json", "noextension"):
            self.assertEqual(check(path, pickle.dumps(Evil()))["state"], DANGER)
            self.assertEqual(check(path, zipped([("a/data.pkl", pickle.dumps(Evil()))]))["state"], DANGER)

    def test_plain_files(self):
        self.assertIsNone(check("config.json", b"{}"))
        self.assertIsNone(check("LICENSE", b"MIT"))
        self.assertIsNone(check("x/LICENSE-CODE", b"MIT"))
        self.assertEqual(check("blob.dat", b"abcd")["state"], REVIEW)


class SafetensorsTests(unittest.TestCase):
    def test_structure(self):
        good = {"__metadata__": {"format": "pt"}, "w": {"dtype": "F32", "shape": [2], "data_offsets": [0, 8]}}
        self.assertEqual(check("m.safetensors", safetensors(good, b"0" * 8))["state"], PASS)
        self.assertEqual(check("m.safetensors", safetensors(good, b"0" * 9))["state"], REVIEW)
        self.assertEqual(check("m.safetensors", b"\xff" * 20)["state"], REVIEW)
        self.assertEqual(check("m.safetensors", b"")["state"], REVIEW)
        good["w"]["shape"] = [3]
        self.assertEqual(check("m.safetensors", safetensors(good, b"0" * 8))["state"], REVIEW)


class SourceTests(unittest.TestCase):
    def test_calls(self):
        for source in (b"import os as o\no.system('x')", b"from subprocess import run\nrun('x')",
                       b"exec('x')", b"import torch\ntorch.load('x')", b"def ("):
            with self.subTest(source):
                self.assertEqual(check("m.py", source)["state"], REVIEW)
        for source in (b"model.eval()", b"import re\nre.compile('x')",
                       b"import torch\ntorch.load('x', weights_only=True)"):
            with self.subTest(source):
                self.assertEqual(check("m.py", source)["state"], PASS)


class DependencyTests(unittest.TestCase):
    def run_deps(self, text, answers=None, path="requirements.txt"):
        self.asked = []

        def query(name, version):
            self.asked.append((name, version))
            answer = (answers or {}).get(name, [])
            if isinstance(answer, Exception):
                raise answer
            return answer
        return analyze_dependencies(path, text.encode(), query)

    def flaw(self, id, aliases=(), severity=None, fixed=None):
        events = [{"introduced": "0"}] + ([{"fixed": fixed}] if fixed else [])
        return {"id": id, "aliases": list(aliases), "database_specific": {"severity": severity},
                "affected": [{"package": {"name": "Foo_Bar"}, "ranges": [{"type": "ECOSYSTEM", "events": events}]}]}

    def test_parsing(self):
        r = self.run_deps("# c\nFoo_Bar[x]==1.2.0 ; python_version>'3' # c\ntorch==2.4.1+cu118\na>=1,<2\nb\n"
                          "c==1.*\nd==1.0 \\\n  --hash=sha256:ab\n--index-url https://pypi.org/simple\n-r requirements-x.txt\n")
        self.assertEqual(set(self.asked), {("foo-bar", "1.2.0"), ("torch", "2.4.1"), ("a", None), ("b", None),
                                           ("c", None), ("d", "1.0")})
        self.assertEqual((r["packages"], r["packages_checked"], len(r["findings"])), (6, 3, 1), r)

    def test_risky_sources(self):
        for line in ("git+https://x/y", "-e .", "foo @ https://x/y.whl", "--extra-index-url https://evil.example/",
                     "--extra-index-url https://evil.example/pypi.org/", "-r other.txt", "???"):
            with self.subTest(line):
                self.assertEqual(self.run_deps(line)["state"], REVIEW)

    def test_flaws_are_merged(self):
        r = self.run_deps("foo-bar==1.9.0", {"foo-bar": [
            self.flaw("GHSA-1", ["CVE-1", "PYSEC-1"], "HIGH", "1.10.0"), self.flaw("PYSEC-1", ["CVE-1"], None, "1.10.0"),
            self.flaw("GHSA-2", ["CVE-2"], "LOW", "1.9.1"), {**self.flaw("GHSA-3"), "withdrawn": "2024"}]})
        self.assertEqual(r["findings"], ["foo-bar 1.9.0: 2 known flaw(s), highest severity HIGH (CVE-1, CVE-2); fixed in 1.10.0"])

    def test_malicious(self):
        answers = {"foo": [self.flaw("MAL-1")]}
        self.assertEqual(self.run_deps("foo==1", answers)["state"], DANGER)
        self.assertEqual(self.run_deps("foo", answers)["state"], REVIEW)

    def test_malicious_wording(self):
        hijacked = {**self.flaw("GHSA-9"), "summary": "Embedded Malicious Code in foo"}
        ordinary = {**self.flaw("GHSA-8"), "details": "Loading a file containing malicious code runs it."}
        self.assertEqual(self.run_deps("foo==1", {"foo": [hijacked]})["state"], DANGER)
        self.assertEqual(self.run_deps("foo==1", {"foo": [ordinary]})["state"], REVIEW)

    def test_clean_and_failure(self):
        self.assertEqual(self.run_deps("foo==1")["state"], PASS)
        self.assertEqual(self.run_deps("foo==1", {"foo": OSError()})["state"], REVIEW)

    def test_pyproject(self):
        self.run_deps('[project]\ndependencies=["a==1"]\n[tool.poetry.dependencies]\npython="^3"\nb="2.0"\nc="^3"\n',
                      path="pyproject.toml")
        self.assertEqual(set(self.asked), {("a", "1"), ("b", "2.0"), ("c", None)})
        self.assertEqual(self.run_deps("[project]\ndependencies=3", path="pyproject.toml")["state"], REVIEW)


class HubTests(unittest.TestCase):
    def test_repo_names(self):
        self.assertTrue(REPO_RE.fullmatch("google-bert/bert-base-uncased"))
        for bad in ("../x", "a/..", "a/b/c", "a/b?x", "", "a"):
            self.assertFalse(REPO_RE.fullmatch(bad), bad)

    def test_hosts(self):
        _check_url("https://us.aws.cdn.hf.co/x")
        for bad in ("http://huggingface.co/", "https://127.0.0.1/", "https://evilhf.co/", "file:///x"):
            with self.assertRaises(OSError):
                _check_url(bad)


if __name__ == "__main__":
    unittest.main()
