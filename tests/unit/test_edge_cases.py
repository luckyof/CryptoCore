"""Граничные условия генератора случайности и форматов аутентификации."""

import io
import struct
import unittest
from unittest.mock import patch

from cryptocore import GCM, EncryptThenMAC, decrypt_cbc_hmac, decrypt_ctr_hmac
from cryptocore.aead import encrypt_gcm_stream, decrypt_gcm_stream
from cryptocore.authentication import derive_keys
from cryptocore.csprng import generate_random_bytes, is_weak_aes_key, sample_entropy
from cryptocore.errors import AuthenticationError, CryptoCoreError
from cryptocore.mac import hmac_sha256
from cryptocore.modes.authenticated import CBC_MAGIC, CTR_MAGIC, transform_ctr_nonce
from cryptocore.modes.gcm import decrypt_gcm


KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")


class CsprngEdgeTests(unittest.TestCase):
    def test_entropy_boundaries_and_rng_contract(self):
        self.assertAlmostEqual(sample_entropy(bytes(range(256))), 8.0)
        self.assertEqual(sample_entropy(b"a" * 100), 0.0)
        with self.assertRaises(ValueError):
            sample_entropy(b"")
        self.assertFalse(is_weak_aes_key(b"short"))
        for result in (b"short", bytearray(16)):
            with patch("cryptocore.csprng.os.urandom", return_value=result):
                with self.assertRaises(CryptoCoreError):
                    generate_random_bytes(16)


class AuthenticatedFormatTests(unittest.TestCase):
    def test_gcm_short_payload_and_nonce_validation(self):
        with self.assertRaises(AuthenticationError):
            decrypt_gcm(b"short", KEY, bytes(12))
        with self.assertRaises(AuthenticationError):
            GCM(KEY).decrypt(b"short")
        with self.assertRaises(CryptoCoreError):
            GCM(KEY, "")
        for operation, args in (
            (encrypt_gcm_stream, (io.BytesIO(), io.BytesIO(), KEY, b"short")),
            (decrypt_gcm_stream, (io.BytesIO(), io.BytesIO(), KEY, b"short")),
        ):
            with self.assertRaises(CryptoCoreError):
                operation(*args)

    def test_ctr_rejects_bad_nonce_counter_and_segment_bounds(self):
        for nonce, counter in ((bytes(11), 0), (bytes(12), True), (bytes(12), 1 << 32)):
            with self.assertRaises(CryptoCoreError):
                transform_ctr_nonce(b"x", KEY, nonce, counter)
        for magic, header in (
            (CTR_MAGIC, CTR_MAGIC + struct.pack(">IQ", 0, 0)),
            (CTR_MAGIC, b"wrong" + struct.pack(">IQ", 1, 0)),
            (CBC_MAGIC, CBC_MAGIC + bytes(33)),
        ):
            with self.subTest(header=header):
                _, auth = derive_keys(KEY, magic)
                data = header + hmac_sha256(auth, bytes(8) + header)
                decrypt = decrypt_ctr_hmac if magic == CTR_MAGIC else decrypt_cbc_hmac
                with self.assertRaises(AuthenticationError):
                    decrypt(data, KEY)

    def test_etm_explicit_iv_and_authenticated_header_validation(self):
        cipher = EncryptThenMAC(KEY, "cbc")
        self.assertEqual(cipher.decrypt(cipher.encrypt(b"message", iv=bytes(16))), b"message")
        with self.assertRaises(CryptoCoreError):
            EncryptThenMAC(KEY, "gcm")
        with self.assertRaises(CryptoCoreError):
            EncryptThenMAC(KEY, "ecb").encrypt(b"message", iv=bytes(16))
        ecb = EncryptThenMAC(KEY, "ecb")
        blob = ecb.encrypt(b"message")
        body = blob[:-32]
        for offset in (0, 5, 6, 29):
            modified = body[:offset] + bytes([body[offset] ^ 1]) + body[offset + 1:]
            _, auth = derive_keys(KEY, b"CryptoCore-EtM-v1/ecb")
            with self.assertRaises(AuthenticationError):
                ecb.decrypt(modified + hmac_sha256(auth, modified))
