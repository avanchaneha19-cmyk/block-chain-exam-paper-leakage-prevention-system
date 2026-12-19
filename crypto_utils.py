"""AES-256-GCM encryption + SHA-256 hashing helpers."""
import hashlib, os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def encrypt_pdf(plain: bytes, paper_id: str, master_key: bytes):
    """Encrypt with a fresh random 256-bit key + 96-bit nonce.
    The per-paper key is itself wrapped (AES-256-GCM) with the server master key,
    so the DB never holds a usable raw key. paper_id is bound as AAD."""
    key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(nonce, plain, paper_id.encode())
    wrap_nonce = os.urandom(12)
    wrapped = wrap_nonce + AESGCM(master_key).encrypt(wrap_nonce, key, b"key:" + paper_id.encode())
    return ciphertext, nonce, wrapped


def decrypt_pdf(ciphertext: bytes, nonce: bytes, wrapped_key: bytes, paper_id: str, master_key: bytes) -> bytes:
    try:
        key = AESGCM(master_key).decrypt(wrapped_key[:12], wrapped_key[12:], b"key:" + paper_id.encode())
        return AESGCM(key).decrypt(nonce, ciphertext, paper_id.encode())
    except InvalidTag:
        raise ValueError("Authentication tag mismatch - ciphertext or key was tampered with")
