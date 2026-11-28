"""
test_crypto.py — Unit tests for RSA-OAEP encryption, decryption, and replay protection.
"""

import time
import unittest
import uuid

from crypto_utils import (
    PayloadValidator,
    decrypt_payload,
    encrypt_payload,
    ensure_keys_exist,
)


class TestCryptoAndReplayProtection(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        ensure_keys_exist()

    def setUp(self) -> None:
        self.validator = PayloadValidator(max_age_seconds=5, expected_command="unlock_pc")

    def test_valid_payload_passes(self) -> None:
        payload = {
            "command": "unlock_pc",
            "timestamp": time.time(),
            "nonce": str(uuid.uuid4()),
        }
        encrypted = encrypt_payload(payload)
        decrypted = decrypt_payload(encrypted)
        result = self.validator.validate(decrypted)
        self.assertEqual(result, payload)

    def test_expired_payload_fails(self) -> None:
        payload = {
            "command": "unlock_pc",
            "timestamp": time.time() - 10,
            "nonce": str(uuid.uuid4()),
        }
        encrypted = encrypt_payload(payload)
        decrypted = decrypt_payload(encrypted)
        with self.assertRaises(ValueError) as ctx:
            self.validator.validate(decrypted)
        self.assertIn("expired", str(ctx.exception).lower())

    def test_replayed_nonce_fails(self) -> None:
        payload = {
            "command": "unlock_pc",
            "timestamp": time.time(),
            "nonce": "fixed-nonce-123",
        }
        encrypted = encrypt_payload(payload)

        # First use should pass
        first_decrypted = decrypt_payload(encrypted)
        self.validator.validate(first_decrypted)

        # Second use with the same nonce should fail
        second_decrypted = decrypt_payload(encrypted)
        with self.assertRaises(ValueError) as ctx:
            self.validator.validate(second_decrypted)
        self.assertIn("replay", str(ctx.exception).lower())


if __name__ == "__main__":
    unittest.main(verbosity=2)
