"""
test_atphor.py
--------------
Simple unit tests for Atphor (Run: python -m unittest -v).
"""

import os
import tempfile
import unittest
from pathlib import Path

from crypto_engine import TamperError, decrypt_file, decrypt_text, encrypt_file, encrypt_text
from key_vault import KeyVault


class TestAtphorSimple(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.vault_dir = self.root / "atphor_vault"
        self.passphrase = "Diploma123!"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_1_key_saved_encrypted_on_disk(self) -> None:
        v = KeyVault(self.vault_dir)
        v.initialize(self.passphrase)
        kid = v.create_key("notes")
        self.assertTrue((self.vault_dir / "keys_vault.enc").is_file())
        self.assertNotIn(v.get_key(kid), (self.vault_dir / "keys_vault.enc").read_bytes())

    def test_2_reboot_persistence_works(self) -> None:
        v1 = KeyVault(self.vault_dir)
        v1.initialize(self.passphrase)
        kid = v1.create_key("reboot-demo")
        token = encrypt_text("Hello Atphor!", v1.get_key(kid), kid)

        src = self.root / "doc.txt"
        src.write_text("Important Diploma Data", encoding="utf-8")
        enc_path = self.root / "doc.txt.atphor"
        encrypt_file(src, enc_path, v1.get_key(kid), kid)
        del v1

        v2 = KeyVault(self.vault_dir)
        self.assertEqual(v2.unlock(self.passphrase, is_reboot_test=True), 1)
        plain, _ = decrypt_text(token, v2.get_key(kid))
        self.assertEqual(plain, "Hello Atphor!")

        out_path = self.root / "doc_restored.txt"
        decrypt_file(enc_path, out_path, v2.get_key(kid))
        self.assertEqual(out_path.read_text(encoding="utf-8"), "Important Diploma Data")

    def test_3_tamper_detection(self) -> None:
        v = KeyVault(self.vault_dir)
        v.initialize(self.passphrase)
        kid = v.create_key("tamper-test")
        key = v.get_key(kid)

        src = self.root / "data.bin"
        src.write_bytes(os.urandom(2048))
        enc = self.root / "data.bin.atphor"
        encrypt_file(src, enc, key, kid)

        blob = bytearray(enc.read_bytes())
        blob[-40] ^= 0xFF
        enc.write_bytes(bytes(blob))

        out = self.root / "data_restored.bin"
        with self.assertRaises(TamperError):
            decrypt_file(enc, out, key)
        self.assertFalse(out.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
