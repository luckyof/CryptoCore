"""Операции с одним блоком AES-128 без дополнения."""

from Crypto.Cipher import AES

from .errors import InvalidCiphertextError
from .modes.ecb import BLOCK_SIZE, _validate_key

__all__ = ["encrypt_block", "decrypt_block"]


def encrypt_block(key: bytes, plaintext: bytes) -> bytes:
    """Зашифровать один 16-байтный блок 16-байтным ключом AES."""
    _validate_key(key)
    if not isinstance(plaintext, bytes) or len(plaintext) != BLOCK_SIZE:
        raise ValueError("открытый блок AES должен содержать ровно 16 байт")
    return AES.new(key, AES.MODE_ECB).encrypt(plaintext)


def decrypt_block(key: bytes, ciphertext: bytes) -> bytes:
    """Расшифровать один 16-байтный блок 16-байтным ключом AES."""
    _validate_key(key)
    if not isinstance(ciphertext, bytes) or len(ciphertext) != BLOCK_SIZE:
        raise InvalidCiphertextError("зашифрованный блок AES должен содержать ровно 16 байт")
    return AES.new(key, AES.MODE_ECB).decrypt(ciphertext)
