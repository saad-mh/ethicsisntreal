import unittest

from crypto_utils import (
    compute_chat_message_hash,
    compute_sha256_hex,
    constant_time_equal,
    verify_chat_message_hash,
)


class CryptoUtilsTests(unittest.TestCase):
    def test_compute_sha256_hex_known_value(self) -> None:
        self.assertEqual(
            compute_sha256_hex(b"hello"),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
        )

    def test_compute_chat_message_hash_is_deterministic(self) -> None:
        hash_one = compute_chat_message_hash("alice", "bob", "hello", "2026-04-08T10:30:00Z")
        hash_two = compute_chat_message_hash("alice", "bob", "hello", "2026-04-08T10:30:00Z")
        self.assertEqual(hash_one, hash_two)

    def test_verify_chat_message_hash_valid(self) -> None:
        timestamp = "2026-04-08T10:30:00Z"
        message_hash = compute_chat_message_hash("alice", "bob", "hello", timestamp)
        self.assertTrue(verify_chat_message_hash("alice", "bob", "hello", timestamp, message_hash))

    def test_verify_chat_message_hash_invalid(self) -> None:
        timestamp = "2026-04-08T10:30:00Z"
        message_hash = compute_chat_message_hash("alice", "bob", "hello", timestamp)
        self.assertFalse(verify_chat_message_hash("alice", "bob", "tampered", timestamp, message_hash))

    def test_constant_time_equal(self) -> None:
        self.assertTrue(constant_time_equal("abc", "abc"))
        self.assertFalse(constant_time_equal("abc", "abd"))


if __name__ == "__main__":
    unittest.main()
