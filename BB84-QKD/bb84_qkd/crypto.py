from __future__ import annotations

import hashlib
import secrets
from typing import Iterable

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

AES_KEY_BYTES = 32
NONCE_BYTES = 12


def _bits_to_bytes(key_bits: Iterable[int]) -> bytes:
    bits = list(key_bits)
    if any(bit not in (0, 1) for bit in bits):
        raise ValueError("key_bits must contain only 0 and 1")
    if not bits:
        return b""
    value = 0
    for bit in bits:
        value = (value << 1) | bit
    return value.to_bytes((len(bits) + 7) // 8, "big")


def privacy_amplify(key_bits: list[int], output_bits: int, salt: bytes | None = None) -> tuple[list[int], bytes]:

    if not 0 < output_bits <= len(key_bits) or any(b not in (0, 1) for b in key_bits):
        raise ValueError("invalid input or output length")
    n = len(key_bits)
    length = n + output_bits - 1
    size = (length + 7) // 8
    if salt is None:
        salt = secrets.token_bytes(size)
    if len(salt) != size:
        raise ValueError("incorrect Toeplitz seed length")
    matrix = int.from_bytes(salt, 'big')
    data = int.from_bytes(_bits_to_bytes(key_bits), 'big')
    mask = (1 << n) - 1
    return [((matrix >> i) & mask & data).bit_count() % 2 for i in range(output_bits)], salt


def key_bits_to_bytes(key_bits: list[int]) -> bytes:

    if not key_bits:
        raise ValueError("empty key")
    if len(key_bits) % 8:
        raise ValueError("key length must be a multiple of 8 bits")
    return _bits_to_bytes(key_bits)


def encrypt_message(message: bytes, key: bytes, associated_data: bytes = b"") -> tuple[bytes, bytes]:

    if len(key) != AES_KEY_BYTES:
        raise ValueError("AES-256 requires a 32-byte key")
    nonce = secrets.token_bytes(NONCE_BYTES)
    ciphertext = AESGCM(key).encrypt(nonce, message, associated_data)
    return nonce, ciphertext


def decrypt_message(ciphertext: bytes, key: bytes, nonce: bytes, associated_data: bytes = b"") -> bytes:

    if len(key) != AES_KEY_BYTES:
        raise ValueError("AES-256 requires a 32-byte key")
    if len(nonce) != NONCE_BYTES:
        raise ValueError("nonce must be 12 bytes")
    return AESGCM(key).decrypt(nonce, ciphertext, associated_data)
