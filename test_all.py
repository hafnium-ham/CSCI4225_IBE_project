import os
import tempfile
import unittest

from charm.toolbox.pairinggroup import PairingGroup

from elgamal_baseline import elgamal_decrypt_file, elgamal_encrypt_file, elgamal_keygen
from filecrypt import decrypt_file, encrypt_file
from ibe_bf import BonehFranklinIBE
from rsa_baseline import rsa_decrypt_file, rsa_encrypt_file, rsa_keygen

ALICE = "alice@nmsu.edu"
BOB = "bob@nmsu.edu"


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ibe = BonehFranklinIBE(PairingGroup("SS512"))
        cls.pk, cls.mk = cls.ibe.setup()
        cls.rsa_pub, cls.rsa_priv = rsa_keygen(2048)
        cls.elg_pub, cls.elg_priv = elgamal_keygen(2048)

    def roundtrip(self, encrypt, decrypt, size=100000):
        data = os.urandom(size)
        with tempfile.TemporaryDirectory() as d:
            src, enc, out = (os.path.join(d, n) for n in ("src", "enc", "out"))
            with open(src, "wb") as f:
                f.write(data)
            encrypt(src, enc)
            decrypt(enc, out)
            with open(out, "rb") as f:
                self.assertEqual(f.read(), data)

    def assert_tamper_fails(self, encrypt, decrypt):
        with tempfile.TemporaryDirectory() as d:
            src, enc, out = (os.path.join(d, n) for n in ("src", "enc", "out"))
            with open(src, "wb") as f:
                f.write(os.urandom(4096))
            encrypt(src, enc)
            # Flip a byte near the middle of the ciphertext
            with open(enc, "r+b") as f:
                size = f.seek(0, os.SEEK_END)
                f.seek(size // 2)
                b = f.read(1)
                f.seek(size // 2)
                f.write(bytes([b[0] ^ 0xFF]))
            with self.assertRaises(ValueError):
                decrypt(enc, out)
            self.assertFalse(os.path.exists(out))

    def test_roundtrip(self):
        sk = self.ibe.extract(self.mk, ALICE)
        for n in (1, 32, 1000, 100000):
            with self.subTest(n=n):
                msg = os.urandom(n)
                ct = self.ibe.encrypt(self.pk, ALICE, msg)
                self.assertEqual(self.ibe.decrypt(self.pk, sk, ct), msg)

    def test_wrong_identity(self):
        sk_bob = self.ibe.extract(self.mk, BOB)
        ct = self.ibe.encrypt(self.pk, ALICE, os.urandom(32))
        self.assertIsNone(self.ibe.decrypt(self.pk, sk_bob, ct))

    def test_tampered_ciphertext(self):
        sk = self.ibe.extract(self.mk, ALICE)
        ct = self.ibe.encrypt(self.pk, ALICE, os.urandom(32))
        other = self.ibe.encrypt(self.pk, ALICE, os.urandom(32))
        ct["U"] = other["U"]
        self.assertIsNone(self.ibe.decrypt(self.pk, sk, ct))

    def test_ibe_file(self):
        sk = self.ibe.extract(self.mk, ALICE)
        self.roundtrip(
            lambda i, o: encrypt_file(self.ibe, self.pk, ALICE, i, o),
            lambda i, o: decrypt_file(self.ibe, self.pk, sk, i, o),
        )

    def test_ibe_file_wrong_key(self):
        sk_bob = self.ibe.extract(self.mk, BOB)
        with tempfile.TemporaryDirectory() as d:
            src, enc, out = (os.path.join(d, n) for n in ("src", "enc", "out"))
            with open(src, "wb") as f:
                f.write(b"secret")
            encrypt_file(self.ibe, self.pk, ALICE, src, enc)
            with self.assertRaises(ValueError):
                decrypt_file(self.ibe, self.pk, sk_bob, enc, out)

    def test_ibe_file_tampered(self):
        sk = self.ibe.extract(self.mk, ALICE)
        self.assert_tamper_fails(
            lambda i, o: encrypt_file(self.ibe, self.pk, ALICE, i, o),
            lambda i, o: decrypt_file(self.ibe, self.pk, sk, i, o),
        )

    def test_rsa_file(self):
        self.roundtrip(
            lambda i, o: rsa_encrypt_file(self.rsa_pub, i, o),
            lambda i, o: rsa_decrypt_file(self.rsa_priv, i, o),
        )

    def test_rsa_file_wrong_key(self):
        _, wrong_priv = rsa_keygen(2048)
        with tempfile.TemporaryDirectory() as d:
            src, enc, out = (os.path.join(d, n) for n in ("src", "enc", "out"))
            with open(src, "wb") as f:
                f.write(b"secret")
            rsa_encrypt_file(self.rsa_pub, src, enc)
            with self.assertRaises(ValueError):
                rsa_decrypt_file(wrong_priv, enc, out)

    def test_rsa_file_tampered(self):
        self.assert_tamper_fails(
            lambda i, o: rsa_encrypt_file(self.rsa_pub, i, o),
            lambda i, o: rsa_decrypt_file(self.rsa_priv, i, o),
        )

    def test_elgamal_file(self):
        self.roundtrip(
            lambda i, o: elgamal_encrypt_file(self.elg_pub, i, o),
            lambda i, o: elgamal_decrypt_file(self.elg_priv, i, o),
        )

    def test_elgamal_file_wrong_key(self):
        _, wrong_priv = elgamal_keygen(2048, group=self.elg_pub["group"])
        with tempfile.TemporaryDirectory() as d:
            src, enc, out = (os.path.join(d, n) for n in ("src", "enc", "out"))
            with open(src, "wb") as f:
                f.write(b"secret")
            elgamal_encrypt_file(self.elg_pub, src, enc)
            with self.assertRaises(ValueError):
                elgamal_decrypt_file(wrong_priv, enc, out)

    def test_elgamal_file_tampered(self):
        self.assert_tamper_fails(
            lambda i, o: elgamal_encrypt_file(self.elg_pub, i, o),
            lambda i, o: elgamal_decrypt_file(self.elg_priv, i, o),
        )