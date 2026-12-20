import hashlib
import json
import os
import shutil
import stat
import sys
import tempfile
import unittest
import zipfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from patchforge.cli import main  # noqa: E402
from patchforge.core.schema_check import validate  # noqa: E402

FIX = ROOT / "tests" / "fixtures" / "sample"
SCHEMA = json.loads((ROOT / "patchforge" / "schemas" / "report.schema.json").read_text())
FAKE_KEY = "AKIA" + "IOSFODNN7EXAMPLE"  # montado em runtime: nada de chave literal no repo


def count_non_dirs(p: Path) -> int:
    return sum(len(fn) for _, _, fn in os.walk(p)) + sum(
        1 for dp, dn, _ in os.walk(p) for d in dn if os.path.islink(os.path.join(dp, d))
    )


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.environ["PATCHFORGE_HOME"] = str(self.tmp / "home")

    def sample(self, secret=True) -> Path:
        d = self.tmp / "sample"
        if not d.exists():
            shutil.copytree(FIX, d)
        env = d / ".env"
        if secret:
            env.write_text(f"AWS_ACCESS_KEY_ID={FAKE_KEY}\n")
        elif env.exists():
            env.unlink()
        return d

    def run_scan(self, path, *extra):
        out, md = self.tmp / "r.json", self.tmp / "r.md"
        for f in (out, md):
            f.unlink(missing_ok=True)
        code = main(["scan", str(path), "--out", str(out), "--out-md", str(md), *extra])
        rep = json.loads(out.read_text()) if out.exists() else None
        return code, rep, out, md

    def make_zip(self, name, entries, deflate=True):
        p = self.tmp / name
        with zipfile.ZipFile(p, "w", zipfile.ZIP_DEFLATED if deflate else zipfile.ZIP_STORED) as z:
            for n, data in entries:
                z.writestr(n, data)
        return p


class TestScan(Base):
    def test_sample_with_secret(self):
        d = self.sample(secret=True)
        code, rep, out, md = self.run_scan(d)
        self.assertEqual(code, 1)  # critério 7: segredo bloqueado → recusa explícita
        self.assertEqual(rep["refusal"]["reason"], "cobertura_incompleta")
        c = rep["coverage"]
        self.assertEqual((c["lidos"], c["ignorados_ruido"], c["bloqueados_segredo"], c["truncados_teto"]), (4, 3, 1, 0))
        self.assertEqual(c["lidos"] + c["ignorados_ruido"] + c["bloqueados_segredo"] + c["truncados_teto"], count_non_dirs(d))
        self.assertEqual(validate(rep, SCHEMA), [])
        st = Counter(f["status"] for f in rep["flows"])
        self.assertEqual(st, Counter(confirmado=2, recusado=2, inconclusivo=1))
        self.assertEqual(rep["input_hash"][:7], "sha256:")
        for f in rep["flows"]:
            if f["status"] == "confirmado":
                line = (d / f["sink"]["file"]).read_text().splitlines()[f["sink"]["line"] - 1]
                self.assertIn(f["sink"]["symbol"], line)
        self.assertIs(rep["test_scaffold"]["executed"], False)
        self.assertEqual(rep["patch_draft"]["authority"], "human_review_required")
        for text in (out.read_text(), md.read_text()):
            self.assertNotIn("AKIA", text)

    def test_confirmed_chain_is_anchored(self):
        _, rep, _, _ = self.run_scan(self.sample(secret=False))
        go = next(f for f in rep["flows"] if f["sink"]["file"] == "run.go" and f["status"] == "confirmado")
        self.assertEqual(go["source"]["symbol"], "os.Args")
        self.assertEqual([p["symbol"] for p in go["path"]], ["cmdline"])
        py = next(f for f in rep["flows"] if f["sink"]["file"] == "app.py" and f["status"] == "confirmado")
        self.assertEqual(py["source"]["symbol"], "sys.argv")
        self.assertEqual([p["symbol"] for p in py["path"]], ["cmd"])
        par = next(f for f in rep["flows"] if f["sink"]["file"] == "param.go")
        self.assertEqual(par["status"], "inconclusivo")
        self.assertIsNone(par["source"])

    def test_clean_exit_zero(self):
        code, rep, _, _ = self.run_scan(self.sample(secret=False))
        self.assertEqual(code, 0)
        self.assertIsNone(rep["refusal"])
        self.assertIn("PATCHFORGE-REVIEW", rep["patch_draft"]["diff"])
        self.assertIn("NÃO EXECUTADO", rep["test_scaffold"]["code"])

    def test_fixture_label(self):
        _, rep, _, _ = self.run_scan(self.sample(secret=False), "--fixture")
        self.assertTrue(rep["fixture"])

    def test_truncation_refuses(self):
        code, rep, _, _ = self.run_scan(self.sample(secret=False), "--max-files", "2")
        self.assertEqual(code, 1)
        self.assertEqual(rep["coverage"]["truncados_teto"], 2)
        self.assertEqual(rep["refusal"]["reason"], "cobertura_incompleta")

    def test_cache_hits_on_second_run(self):
        d = self.sample(secret=False)
        _, r1, _, _ = self.run_scan(d)
        _, r2, _, _ = self.run_scan(d)
        self.assertEqual(r1["cache_stats"]["hits"], 0)
        self.assertEqual(r2["cache_stats"]["hits"], r1["cache_stats"]["misses"])
        self.assertEqual([f["evidence_id"] for f in r1["flows"]], [f["evidence_id"] for f in r2["flows"]])

    def test_vercel_caps_and_local_does_not(self):
        d = self.tmp / "many"
        d.mkdir()
        for i in range(60):
            (d / f"f{i:02d}.go").write_text("package x\n")
        c1, r1, _, _ = self.run_scan(d, "--max-files", "500", "--runtime", "vercel")
        self.assertEqual((c1, r1["coverage"]["lidos"], r1["coverage"]["truncados_teto"]), (1, 50, 10))
        c2, r2, _, _ = self.run_scan(d, "--max-files", "500")
        self.assertEqual((c2, r2["coverage"]["lidos"]), (0, 60))


class TestUsage(Base):
    def test_ai_send_on_rejected(self):
        self.assertEqual(main(["scan", str(self.sample()), "--ai-send", "on"]), 2)

    def test_whole_repo_without_scope(self):
        repo = self.tmp / "repo"
        (repo / ".git").mkdir(parents=True)
        (repo / "a.go").write_text("package a\n")
        self.assertEqual(self.run_scan(repo)[0], 2)
        self.assertEqual(self.run_scan(repo, "--scope", ".")[0], 0)

    def test_scope_escape(self):
        self.assertEqual(self.run_scan(self.sample(), "--scope", "../x")[0], 2)

    def test_missing_path_and_bad_flag(self):
        self.assertEqual(main(["scan", str(self.tmp / "nope")]), 2)
        self.assertEqual(main(["scan", str(self.tmp), "--runtime", "x"]), 2)


class TestZip(Base):
    def test_zip_ok_and_hash(self):
        z = self.make_zip("ok.zip", [("run.go", (FIX / "run.go").read_text())])
        code, rep, _, _ = self.run_scan(z)
        self.assertEqual(code, 0)
        self.assertEqual(rep["input_hash"], "sha256:" + hashlib.sha256(z.read_bytes()).hexdigest())
        self.assertEqual(rep["coverage"]["lidos"], 1)

    def test_zipbomb(self):
        z = self.make_zip("bomb.zip", [("zeros.bin", b"\0" * (30 * 1024 * 1024))])
        code, rep, _, _ = self.run_scan(z)
        self.assertEqual((code, rep["refusal"]["reason"]), (1, "zipbomb"))
        self.assertEqual(rep["input_hash"], "sha256:" + hashlib.sha256(z.read_bytes()).hexdigest())

    def test_zip_slip(self):
        z = self.make_zip("slip.zip", [("../evil.go", "package x\n")])
        code, rep, _, _ = self.run_scan(z)
        self.assertEqual((code, rep["refusal"]["reason"]), (1, "zip_slip"))

    def test_symlink(self):
        p = self.tmp / "sym.zip"
        with zipfile.ZipFile(p, "w") as zf:
            zi = zipfile.ZipInfo("link")
            zi.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(zi, "/etc/passwd")
        code, rep, _, _ = self.run_scan(p)
        self.assertEqual((code, rep["refusal"]["reason"]), (1, "symlink"))


class TestSchema(unittest.TestCase):
    def test_rejects_bad_report(self):
        bad = {"schema_version": "9", "test_scaffold": {"executed": True}}
        errs = validate(bad, SCHEMA)
        self.assertTrue(any("schema_version" in e for e in errs))
        self.assertTrue(any("executed" in e for e in errs))


if __name__ == "__main__":
    unittest.main()
