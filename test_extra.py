"""Extra tests. Run together with the others: python3 -m unittest -v test_all test_extra"""
import os
import struct
import tempfile
import unittest
from pathlib import Path

from charm.toolbox.pairinggroup import PairingGroup, G1, ZR

import bench
import opcounts
from bench_ops import bench_primitives
from elgamal_baseline import elgamal_decrypt_file, elgamal_keygen
from filecrypt import decrypt_file, encrypt_file
from ibe_bf import BonehFranklinBasic, BonehFranklinIBE
from rsa_baseline import rsa_decrypt_file, rsa_encrypt_file, rsa_keygen
from stream_aead import CHUNK_SIZE, write_encrypted_stream

ALICE = "alice@nmsu.edu"
BOB = "bob@nmsu.edu"
PARAM_1024 = Path(__file__).parent / "params" / "a_1024.param"

# Charm crashes if a group is freed while elements made from it exist, so keep them all.
SS512 = PairingGroup("SS512")
BN254 = PairingGroup("BN254")
A1024 = PairingGroup(str(PARAM_1024), param_file=True) if PARAM_1024.exists() else None


def flip_byte(data: bytes, i: int) -> bytes:
    return data[:i] + bytes([data[i] ^ 0xFF]) + data[i + 1:]


class FileTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        d = Path(self._tmp.name)
        self.src, self.enc, self.out = d / "src", d / "enc", d / "out"

    def write_src(self, data: bytes):
        self.src.write_bytes(data)


class TestBasicAndFullIdent(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.full = BonehFranklinIBE(SS512)
        cls.basic = BonehFranklinBasic(SS512)
        cls.pk, cls.mk = cls.full.setup()
        cls.sk = cls.full.extract(cls.mk, ALICE)

    def test_basic_roundtrip(self):
        for n in (1, 32, 1000):
            msg = os.urandom(n)
            ct = self.basic.encrypt(self.pk, ALICE, msg)
            self.assertEqual(self.basic.decrypt(self.pk, self.sk, ct), msg)

    def test_basic_has_no_integrity_check(self):
        """BasicIdent is malleable: flipping a bit of V flips the same bit of the message."""
        msg = os.urandom(32)
        ct = self.basic.encrypt(self.pk, ALICE, msg)
        ct["V"] = flip_byte(ct["V"], 0)
        self.assertEqual(self.basic.decrypt(self.pk, self.sk, ct), flip_byte(msg, 0))

    def test_full_rejects_changed_V_or_W(self):
        for part in ("V", "W"):
            with self.subTest(part=part):
                ct = self.full.encrypt(self.pk, ALICE, os.urandom(32))
                ct[part] = flip_byte(ct[part], 0)
                self.assertIsNone(self.full.decrypt(self.pk, self.sk, ct))

    def test_full_rejects_garbage_input(self):
        for bad in (b"not a ciphertext", {}, {"U": 1, "V": b"x", "W": b"y"}):
            with self.subTest(bad=bad):
                self.assertIsNone(self.full.decrypt(self.pk, self.sk, bad))

    def test_message_starting_with_zero_byte(self):
        """Charm's own IBE_BonehFranklin fails on these; ours works on bytes."""
        msg = b"\x00" + os.urandom(31)
        ct = self.full.encrypt(self.pk, ALICE, msg)
        self.assertEqual(self.full.decrypt(self.pk, self.sk, ct), msg)

    def test_encryption_is_randomized(self):
        msg = os.urandom(32)
        a = self.full.encrypt(self.pk, ALICE, msg)
        b = self.full.encrypt(self.pk, ALICE, msg)
        self.assertNotEqual(a["V"], b["V"])

    def test_extract_is_deterministic_and_identity_specific(self):
        again = self.full.extract(self.mk, ALICE)
        self.assertEqual(again["d_id"], self.sk["d_id"])
        self.assertNotEqual(self.full.extract(self.mk, BOB)["d_id"], self.sk["d_id"])

    def test_identity_is_case_sensitive(self):
        sk = self.full.extract(self.mk, ALICE.upper())
        ct = self.full.encrypt(self.pk, ALICE, os.urandom(32))
        self.assertIsNone(self.full.decrypt(self.pk, sk, ct))


class TestOtherCurves(FileTestCase):
    def roundtrip(self, group):
        ibe = BonehFranklinIBE(group)
        pk, mk = ibe.setup()
        sk = ibe.extract(mk, ALICE)
        data = os.urandom(300000)
        self.write_src(data)
        encrypt_file(ibe, pk, ALICE, str(self.src), str(self.enc))
        decrypt_file(ibe, pk, sk, str(self.enc), str(self.out))
        self.assertEqual(self.out.read_bytes(), data)
        with self.assertRaises(ValueError):
            decrypt_file(ibe, pk, ibe.extract(mk, BOB), str(self.enc), str(self.out) + "2")

    def test_bn254_asymmetric(self):
        self.roundtrip(BN254)

    @unittest.skipIf(A1024 is None, "params/a_1024.param not found")
    def test_type_a_1024(self):
        self.roundtrip(A1024)


class TestFileFormat(FileTestCase):
    @classmethod
    def setUpClass(cls):
        cls.rsa_pub, cls.rsa_priv = rsa_keygen(2048)
        cls.ibe = BonehFranklinIBE(SS512)
        cls.pk, cls.mk = cls.ibe.setup()
        cls.sk = cls.ibe.extract(cls.mk, ALICE)

    def test_sizes_around_the_chunk_boundary(self):
        for n in (0, 1, CHUNK_SIZE - 1, CHUNK_SIZE, CHUNK_SIZE + 1):
            with self.subTest(size=n):
                data = os.urandom(n)
                self.write_src(data)
                rsa_encrypt_file(self.rsa_pub, str(self.src), str(self.enc))
                rsa_decrypt_file(self.rsa_priv, str(self.enc), str(self.out))
                self.assertEqual(self.out.read_bytes(), data)

    def test_ibe_empty_file(self):
        self.write_src(b"")
        encrypt_file(self.ibe, self.pk, ALICE, str(self.src), str(self.enc))
        decrypt_file(self.ibe, self.pk, self.sk, str(self.enc), str(self.out))
        self.assertEqual(self.out.read_bytes(), b"")

    def test_ibe_overhead_is_small_and_constant(self):
        """Regression: the old benchmark wrote str(dict) and got 2.9x expansion."""
        sizes = []
        for n in (1024, 1024 * 1024):
            self.write_src(os.urandom(n))
            encrypt_file(self.ibe, self.pk, ALICE, str(self.src), str(self.enc))
            sizes.append(self.enc.stat().st_size - n)
        self.assertEqual(sizes[0], sizes[1])
        self.assertLess(sizes[0], 1024)

    def test_same_file_encrypts_differently_each_time(self):
        self.write_src(os.urandom(5000))
        encrypt_file(self.ibe, self.pk, ALICE, str(self.src), str(self.enc))
        first = self.enc.read_bytes()
        encrypt_file(self.ibe, self.pk, ALICE, str(self.src), str(self.enc))
        self.assertNotEqual(first, self.enc.read_bytes())

    def test_wrong_scheme_is_rejected(self):
        self.write_src(os.urandom(5000))
        rsa_encrypt_file(self.rsa_pub, str(self.src), str(self.enc))
        with self.assertRaises(ValueError):
            decrypt_file(self.ibe, self.pk, self.sk, str(self.enc), str(self.out))

    def test_truncated_files_are_rejected(self):
        self.write_src(os.urandom(5000))
        encrypt_file(self.ibe, self.pk, ALICE, str(self.src), str(self.enc))
        full = self.enc.read_bytes()
        for cut in (0, 3, 6, 100, len(full) - 1, len(full) - 16):
            with self.subTest(cut=cut):
                self.enc.write_bytes(full[:cut])
                with self.assertRaises(ValueError):
                    decrypt_file(self.ibe, self.pk, self.sk, str(self.enc), str(self.out))
                self.assertFalse(self.out.exists())

    def test_changed_header_is_rejected(self):
        """The wrapped key is bound into the GCM tag, so changing it must fail."""
        self.write_src(os.urandom(5000))
        rsa_encrypt_file(self.rsa_pub, str(self.src), str(self.enc))
        self.enc.write_bytes(flip_byte(self.enc.read_bytes(), 20))
        with self.assertRaises(ValueError):
            rsa_decrypt_file(self.rsa_priv, str(self.enc), str(self.out))

    def test_wrong_ibe_key_writes_no_output(self):
        self.write_src(os.urandom(5000))
        encrypt_file(self.ibe, self.pk, ALICE, str(self.src), str(self.enc))
        with self.assertRaises(ValueError):
            decrypt_file(self.ibe, self.pk, self.ibe.extract(self.mk, BOB), str(self.enc), str(self.out))
        self.assertFalse(self.out.exists())


class TestElGamalInput(FileTestCase):
    @classmethod
    def setUpClass(cls):
        cls.pub, cls.priv = elgamal_keygen(2048)  # same cache as test_all, so no second prime search

    def test_bad_c1_is_rejected(self):
        p = int(self.priv["p"])
        for c1 in (0, p, p + 5):
            with self.subTest(c1=c1):
                raw = c1.to_bytes(max(1, (c1.bit_length() + 7) // 8), "big")
                self.write_src(b"hello")
                write_encrypted_stream(b"ELG1", struct.pack(">I", len(raw)) + raw, os.urandom(32),
                                       str(self.src), str(self.enc))
                with self.assertRaises(ValueError):
                    elgamal_decrypt_file(self.priv, str(self.enc), str(self.out))


class TestBenchmarkCode(FileTestCase):
    def test_ibe_row_is_a_real_roundtrip(self):
        """Regression for the benchmark bug: IBE must go through filecrypt and decrypt correctly."""
        label, setup_ms, enc_fn, dec_fn = bench.make_schemes(["ibe"], "SS512", 2048, 2048)[0]
        row = bench.bench_scheme(label, setup_ms, enc_fn, dec_fn, 0.25, 1, Path(self._tmp.name))
        self.assertEqual(row["scheme"], "IBE-SS512")
        self.assertLess(row["overhead_bytes"], 1024)

    @unittest.skipIf(A1024 is None, "params/a_1024.param not found")
    def test_param_file_curve_survives_cleanup(self):
        """Regression: a .param group used to segfault when the benchmark released it."""
        import gc
        label, setup_ms, enc_fn, dec_fn = bench.make_schemes(["ibe"], str(PARAM_1024), 2048, 2048)[0]
        row = bench.bench_scheme(label, setup_ms, enc_fn, dec_fn, 0.05, 1, Path(self._tmp.name))
        del enc_fn, dec_fn
        gc.collect()
        self.assertEqual(row["scheme"], "IBE-a_1024")

    def test_all_schemes_use_their_own_keys(self):
        """Regression: RSA and ElGamal used to share variable names and ended up with the wrong keys."""
        schemes = bench.make_schemes(["rsa", "elgamal", "ibe"], "SS512", 1024, 1024)
        self.assertEqual([s[0] for s in schemes], ["RSA-1024", "ElGamal-1024", "IBE-SS512"])
        for label, setup_ms, enc_fn, dec_fn in schemes:
            row = bench.bench_scheme(label, setup_ms, enc_fn, dec_fn, 0.02, 1, Path(self._tmp.name))
            self.assertEqual(row["scheme"], label)

    def test_benchmark_notices_a_wrong_decryption(self):
        def enc(i, o):
            Path(o).write_bytes(Path(i).read_bytes())

        def bad_dec(i, o):
            Path(o).write_bytes(b"None")

        with self.assertRaises(RuntimeError):
            bench.bench_scheme("bad", 0.0, enc, bad_dec, 0.01, 1, Path(self._tmp.name))

    def test_csv_is_sorted_and_complete(self):
        rows = [{"scheme": "B", "size_mib": 2.0, "x": 1}, {"scheme": "A", "size_mib": 4.0, "x": 2},
                {"scheme": "A", "size_mib": 1.0, "x": 3}]
        out = Path(self._tmp.name) / "r.csv"
        bench.write_csv(rows, out)
        lines = out.read_text().strip().splitlines()
        self.assertEqual(lines[0], "scheme,size_mib,x")
        self.assertEqual([l.split(",")[0:2] for l in lines[1:]], [["A", "1.0"], ["A", "4.0"], ["B", "2.0"]])


class TestOpsTools(unittest.TestCase):
    def test_primitives_are_positive(self):
        r = bench_primitives(SS512, trials=3)
        self.assertEqual(set(r), {"pairing", "g1_mul", "gt_exp", "hash_g1"})
        self.assertTrue(all(v > 0 for v in r.values()))

    def test_predict_adds_up(self):
        prim = {"pairing": 2.0, "g1_mul": 3.0, "gt_exp": 5.0, "hash_g1": 7.0}
        self.assertEqual(opcounts.predict({"P": 2, "M1": 1}, prim), 7.0)
        self.assertEqual(opcounts.predict(opcounts.COUNTS["encrypt"], prim), 7 + 2 + 3 + 5)

    def test_pure_python_multiplication_matches_charm(self):
        import ast
        from charm.toolbox.pairingcurves import params
        from pure_ec import affine_mul, jacobian_mul
        q = int(dict(line.split(None, 1) for line in params["SS512"].splitlines())["q"])
        P, a = SS512.random(G1), SS512.random(ZR)
        coords = lambda E: tuple(int(v) for v in ast.literal_eval(str(E)))
        want, x, y = coords(a * P), *coords(P)
        self.assertEqual(affine_mul(int(a), (x, y), q), want)
        self.assertEqual(jacobian_mul(int(a), (x, y), q), want)

    def test_plot_ops_writes_both_figures(self):
        import plot_ops
        fake = {"curves": {"SS512": {"rbits": 160, "qbits": 512, "security": 80}},
                "primitives": {"SS512": {"pairing": 1e-3, "g1_mul": 1e-3, "gt_exp": 1e-4, "hash_g1": 2e-3}},
                "charm": {"SS512": {op: {"ours_s": 1e-3, "charm_s": 2e-3} for op in plot_ops.OPS}}}
        here = os.getcwd()
        with tempfile.TemporaryDirectory() as d:
            os.chdir(d)
            try:
                plot_ops.plot_primitives(fake)
                plot_ops.plot_charm(fake)
                self.assertTrue(os.path.exists("figures/primitives.png"))
                self.assertTrue(os.path.exists("figures/charm_comparison.png"))
            finally:
                os.chdir(here)

    def test_report_assets_drop_duplicate_rows(self):
        import make_report_assets as m
        header = "scheme,size_mib,keygen_setup_ms,enc_ms,enc_sd_ms,enc_mib_s,dec_ms,dec_sd_ms,dec_mib_s,overhead_bytes\n"
        line = "RSA-2048,1.0,1,1,0,1,1,0,1,292\n"
        with tempfile.TemporaryDirectory() as d:
            a, b = Path(d) / "a.csv", Path(d) / "b.csv"
            a.write_text(header + line)
            b.write_text(header + line + "IBE-BN254,1.0,1,1,0,1,1,0,1,202\n")
            rows = m.load_rows([str(a), str(b)])
        self.assertEqual(sorted(r["scheme"] for r in rows), ["IBE-BN254", "RSA-2048"])


    def test_ops_tables_are_generated_from_the_json(self):
        import make_ops_tables
        prim = {"pairing": 1e-3, "g1_mul": 1e-3, "gt_exp": 1e-4, "hash_g1": 2e-3}
        ops = ("setup", "extract", "encrypt", "decrypt")
        fake = {"curves": {"SS512": {"rbits": 160, "qbits": 512, "security": 80},
                           "A1024": {"rbits": 224, "qbits": 1024, "security": 112}},
                "trials": 7,
                "primitives": {"SS512": prim, "A1024": {k: v * 4 for k, v in prim.items()}},
                "charm": {c: {op: {"ours_s": 1e-3, "charm_s": 2e-3} for op in ops} for c in ("SS512", "A1024")}}
        tables = make_ops_tables.build(fake)
        self.assertEqual(set(tables), {"prims", "charm", "opcount", "growth", "nonhybrid"})
        self.assertIn("median of 7 calls", tables["prims"])
        self.assertIn("2.00", tables["charm"])  # Charm / ours
        for text in tables.values():
            self.assertIn("\\begin{table}", text)

    def test_security_levels_and_keysize_chart(self):
        import make_report_assets as m
        self.assertEqual(m.family_and_level("RSA-2048"), ("RSA", 112))
        self.assertEqual(m.family_and_level("ElGamal-3072"), ("ElGamal", 128))
        self.assertEqual(m.family_and_level("IBE-SS512"), ("IBE", 80))
        self.assertEqual(m.family_and_level("IBE-BN254"), ("IBE", None))  # no security claim for BN254
        base = {"enc_sd_ms": 0, "enc_mib_s": 1, "dec_sd_ms": 0, "dec_mib_s": 1, "overhead_bytes": 1, "keygen_setup_ms": 1}
        rows = [dict(base, scheme=s, size_mib=mb, enc_ms=10.0 * mb, dec_ms=5.0 * mb)
                for s in ("RSA-1024", "RSA-2048", "IBE-SS512", "IBE-a_1024", "IBE-BN254") for mb in (1.0, 4.0)]
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "k.png"
            m.make_keysize_chart(rows, out)
            self.assertTrue(out.exists())

    def test_throughput_and_latency_charts_are_written(self):
        import make_report_assets as m
        base = {"enc_sd_ms": 0, "dec_sd_ms": 0, "overhead_bytes": 1, "keygen_setup_ms": 1}
        rows = [dict(base, scheme=s, size_mib=mb, enc_ms=10.0 * mb, dec_ms=5.0 * mb, enc_mib_s=100.0, dec_mib_s=200.0)
                for s in ("RSA-1024", "ElGamal-2048", "IBE-a_1536", "IBE-BN254") for mb in (1.0, 4.0)]
        with tempfile.TemporaryDirectory() as d:
            for name, fn in (("t.png", m.make_throughput_chart), ("l.png", m.make_latency_chart)):
                fn(rows, Path(d) / name)
                self.assertTrue((Path(d) / name).exists())

    def test_results_table_escapes_underscores_and_flags_missing_details(self):
        import make_report_assets as m
        row = {"scheme": "IBE-a_1024", "size_mib": 4.0, "enc_ms": 1.0, "enc_sd_ms": 0.1, "enc_mib_s": 4.0,
               "dec_ms": 1.0, "dec_sd_ms": 0.1, "dec_mib_s": 4.0, "overhead_bytes": 290}
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "t.tex"
            m.write_latex_table([row], out)  # no hardware or trial count given
            text = out.read_text()
        self.assertIn("IBE-a\\_1024", text)
        self.assertIn("\\todo{hardware}", text)  # shows red in the draft, stops the final build


class TestGeneratedSections(unittest.TestCase):
    """make_sections.py must build the report text from data alone, and refuse incomplete data."""

    SIZES = [4.0, 16.0, 64.0]
    LEVEL_SCHEMES = {80: ("RSA-1024", "ElGamal-1024", "IBE-SS512"), 112: ("RSA-2048", "ElGamal-2048", "IBE-a_1024"),
                     128: ("RSA-3072", "ElGamal-3072", "IBE-a_1536")}

    def make_run(self, d, drop=None):
        import json
        header = "scheme,size_mib,keygen_setup_ms,enc_ms,enc_sd_ms,enc_mib_s,dec_ms,dec_sd_ms,dec_mib_s,overhead_bytes\n"
        for name, level in (("r80.csv", 80), ("r112.csv", 112), ("r128.csv", 128)):
            lines = [header]
            for k, scheme in enumerate(self.LEVEL_SCHEMES[level]):
                if scheme == drop:
                    continue
                for mb in self.SIZES:
                    ms = 5.0 + mb * (1 + k) / 4 + level / 10
                    lines.append(f"{scheme},{mb},1,{ms},0.1,{mb / ms * 1000},{ms / 2},0.1,{mb / ms * 2000},{200 + 100 * k + level}\n")
            (Path(d) / name).write_text("".join(lines))
        prim = {"pairing": 1e-3, "g1_mul": 1e-3, "gt_exp": 1e-4, "hash_g1": 2e-3}
        curves = {"SS512": (160, 512, 80), "A1024": (224, 1024, 112), "A1536": (256, 1536, 128)}
        ops = {"curves": {c: {"rbits": r, "qbits": q, "security": s} for c, (r, q, s) in curves.items()}, "trials": 100,
               "primitives": {c: {k: v * (i + 1) ** 2 for k, v in prim.items()} for i, c in enumerate(curves)},
               "charm": {c: {op: {"ours_s": 2e-3 * (i + 1), "charm_s": 2.2e-3 * (i + 1)} for op in ("setup", "extract", "encrypt", "decrypt")}
                         for i, c in enumerate(curves)}}
        part = lambda ms: {"ms_per_call": ms, "hash": 0.5, "pair": 0.2, "own": 0.29, "python_helpers": 0.005}
        prof = {"ours_encrypt": part(3.0), "charm_encrypt": part(3.1), "ours_decrypt": part(1.5), "charm_decrypt": part(1.5),
                "ismember_ms": 0.7, "enc_plain_ms": 3.0, "enc_cached_ms": 1.0, "enc_pp_ms": 0.9,
                "ec_affine_ms": 12.0, "ec_jacobian_ms": 6.0, "ec_pbc_ms": 0.8}
        plat = {"cpu": "Test CPU", "logical_cores": "8", "ram_gib": 16, "os": "TestOS 1", "python": "3.13.0", "charm_version": "0.62",
                "cryptography_version": "46.0", "charm_bf_decrypt_checks_membership": False}
        cfg = {"sizes": self.SIZES, "trials": 5, "commands": ["python3 bench.py --sizes 4,16,64", 'python3 make_report_assets.py r80.csv --hardware "..." --trials 5'], "caffeinate": True,
               "elgamal_levels": [80, 112, 128]}
        for name, obj in (("ops_results.json", ops), ("profile.json", prof), ("platform.json", plat), ("run_config.json", cfg)):
            (Path(d) / name).write_text(json.dumps(obj))

    def run_sections(self, d):
        import make_sections
        here = os.getcwd()
        os.chdir(d)
        try:
            make_sections.main()
        finally:
            os.chdir(here)

    def test_text_is_generated_from_the_data(self):
        with tempfile.TemporaryDirectory() as d:
            self.make_run(d)
            self.run_sections(d)
            for name in ("sec5_generated.tex", "sec7_1_generated.tex", "sec7_2_generated.tex", "numbers.tex", "appendix_commands.tex"):
                self.assertTrue((Path(d) / name).read_text().strip(), name)
            sec5 = (Path(d) / "sec5_generated.tex").read_text()
            self.assertIn("Test CPU", sec5)
            self.assertIn("4, 16 and 64", sec5)
            self.assertIn("5 times", sec5)
            commands = (Path(d) / "appendix_commands.tex").read_text()
            self.assertIn("Test CPU", commands)
            self.assertNotIn('"..."', commands)
            sec71 = (Path(d) / "sec7_1_generated.tex").read_text()
            self.assertIn("standard deviation over the 5 trials", sec71)
            numbers = (Path(d) / "numbers.tex").read_text()
            self.assertIn("\\renewcommand{\\OvIBEList}{", numbers)
            self.assertNotIn("todo", numbers)  # versions were known, so nothing is left to fill in
            self.assertIn("does not check group membership", numbers)
            for name in ("ConcSmallSentence", "ConcLargeSentence", "ConcSpreadSentence", "ConcKeySentence"):
                self.assertIn("\\renewcommand{\\" + name + "}", numbers)

    def test_incomplete_data_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            self.make_run(d, drop="IBE-a_1024")
            with self.assertRaises(SystemExit) as ctx:
                self.run_sections(d)
            self.assertIn("IBE at 112 bits", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
