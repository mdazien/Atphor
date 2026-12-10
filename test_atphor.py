"""
test_atphor.py
--------------
Automated unit test suite for Atphor (Run: python -m unittest -v).
"""

import tempfile
import unittest

from crypto_engine import decrypt_message, encrypt_message, make_key
from history_store import HistoryStore


class TestAtphorSuite(unittest.TestCase):
    def test_1_any_device_with_key_can_decrypt(self) -> None:
        key = make_key()
        self.assertEqual(len(key), 22)
        token = encrypt_message("Meet at 5 PM", key)
        self.assertTrue(token.startswith("ATP1."))
        self.assertEqual(decrypt_message(token, key), "Meet at 5 PM")

    def test_2_wrong_key_or_tamper_fails(self) -> None:
        key1, key2 = make_key(), make_key()
        token = encrypt_message("Confidential Message", key1)
        with self.assertRaises(ValueError):
            decrypt_message(token, key2)
        bad = token[:-3] + ("A" if token[-1] != "A" else "B")
        with self.assertRaises(ValueError):
            decrypt_message(bad, key1)

    def test_3_history_survives_restart_without_saving_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            key = make_key()
            token = encrypt_message("Persistent Record", key)
            s1 = HistoryStore(tmp)
            s1.add("ENCRYPT", "OK", token)
            del s1

            s2 = HistoryStore(tmp)
            self.assertEqual(len(s2.recent()), 1)
            self.assertNotIn(key, s2.file.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
