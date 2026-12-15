"""Проверки AES-128 по приложению F NIST SP 800-38A."""

import unittest

from cryptocore.aes import decrypt_block, encrypt_block
from cryptocore.errors import InvalidCiphertextError, InvalidKeyError
from cryptocore.modes import decrypt_ecb, encrypt_ecb
from cryptocore.modes.feedback import MODES


KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
IV = bytes(range(16))
PLAINTEXT = bytes.fromhex(
    "6bc1bee22e409f96e93d7e117393172a ae2d8a571e03ac9c9eb76fac45af8e51 "
    "30c81c46a35ce411e5fbc1191a0a52ef f69f2445df4f9b17ad2b417be66c3710"
)
VECTORS = {
    "ecb": "3ad77bb40d7a3660a89ecaf32466ef97 f5d3d58503b9699de785895a96fdbaaf "
           "43b1cd7f598ece23881b00e3ed030688 7b0c785e27e8ad3f8223207104725dd4",
    "cbc": "7649abac8119b246cee98e9b12e9197d 5086cb9b507219ee95db113a917678b2 "
           "73bed6b8e3c1743b7116e69e22229516 3ff1caa1681fac09120eca307586e1a7",
    "cfb": "3b3fd92eb72dad20333449f8e83cfb4a c8a64537a0b3a93fcde3cdad9f1ce58b "
           "26751f67a3cbb140b1808cf187a4f4df c04b05357c5d1c0eeac4c66f9ff7f2e6",
    "ofb": "3b3fd92eb72dad20333449f8e83cfb4a 7789508d16918f03f53c52dac54ed825 "
           "9740051e9c5fecf64344f7a82260edcc 304c6528f659c77866a510d9c1d6ae5e",
    "ctr": "874d6191b620e3261bef6864990db6ce 9806f66b7970fdff8617187bb9fffdff "
           "5ae4df3edbd5d35e5b4f09020db03eab 1e031dda2fbe03d1792170a0f3009cee",
}


class AesKnownAnswerTests(unittest.TestCase):
    def test_aes_block_and_rejection_of_wrong_lengths(self):
        expected = bytes.fromhex(VECTORS["ecb"])
        for offset in range(0, len(PLAINTEXT), 16):
            block = PLAINTEXT[offset:offset + 16]
            encrypted = expected[offset:offset + 16]
            self.assertEqual(encrypt_block(KEY, block), encrypted)
            self.assertEqual(decrypt_block(KEY, encrypted), block)
        for invalid in (b"", bytes(17), "x" * 16):
            with self.assertRaises(ValueError):
                encrypt_block(KEY, invalid)
            with self.assertRaises(InvalidCiphertextError):
                decrypt_block(KEY, invalid)
        for operation in (encrypt_block, decrypt_block):
            with self.assertRaises(InvalidKeyError):
                operation(b"short", bytes(16))

    def test_modes_against_published_four_blocks(self):
        for mode, hex_value in VECTORS.items():
            with self.subTest(mode=mode):
                expected = bytes.fromhex(hex_value)
                iv = bytes(range(0xf0, 0x100)) if mode == "ctr" else IV
                if mode == "ecb":
                    encrypted = encrypt_ecb(PLAINTEXT, KEY)
                    extra = encrypt_block(KEY, b"\x10" * 16)
                    self.assertEqual(encrypted, expected + extra)
                    self.assertEqual(decrypt_ecb(expected + extra, KEY), PLAINTEXT)
                    continue
                encrypt, decrypt = MODES[mode]
                encrypted = encrypt(PLAINTEXT, KEY, iv)
                # Для ECB/CBC приложение добавляет целый блок PKCS#7.
                extra = b""
                if mode == "cbc":
                    extra = encrypt_block(KEY, bytes(byte ^ 0x10 for byte in expected[-16:]))
                self.assertEqual(encrypted, expected + extra)
                self.assertEqual(decrypt(expected + extra, KEY, iv), PLAINTEXT)
