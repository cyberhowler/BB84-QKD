
import base64
import binascii
import json
import os
import secrets
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from .crypto import encrypt_message, decrypt_message


def now():
    return datetime.now(timezone.utc).isoformat(timespec='microseconds')


def default_path():
    return Path.home() / '.bb84-qkd' / 'keys.sqlite3'


def derive(password, salt):
    if not password:
        raise ValueError('Vault password cannot be empty')
    return Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(password.encode('utf-8'))


def metadata(key_id, created, nonce):
    return json.dumps(['bb84-v1', key_id, created, nonce.hex()], separators=(',', ':')).encode()


def connect(path):
    path = Path(path).expanduser()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
    os.close(fd)
    if os.name == 'posix':
        os.chmod(path, 0o600)
    db = sqlite3.connect(path, timeout=30, isolation_level=None)
    db.execute('PRAGMA secure_delete=ON')
    db.execute('PRAGMA synchronous=FULL')
    db.execute('''CREATE TABLE IF NOT EXISTS messages (
        id TEXT PRIMARY KEY, created_utc TEXT NOT NULL, nonce BLOB NOT NULL UNIQUE,
        salt BLOB, wrap_nonce BLOB, wrapped_key BLOB, consumed_utc TEXT)''')
    return db


def seal(message, key, password, path):
    if len(password) < 7:
        raise ValueError('Use a vault password of at least 7 characters')
    key_id = secrets.token_hex(16)
    created = now()
    nonce = secrets.token_bytes(12)
    aad = metadata(key_id, created, nonce)
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    ciphertext = AESGCM(key).encrypt(nonce, message, aad)
    salt = secrets.token_bytes(16)
    wrap_nonce, wrapped = encrypt_message(key, derive(password, salt), aad)
    db = connect(path)
    try:
        db.execute('INSERT INTO messages VALUES (?,?,?,?,?,?,NULL)',
                   (key_id, created, nonce, salt, wrap_nonce, wrapped))
    finally:
        db.close()
    token = 'bb84v1.' + key_id + '.' + base64.urlsafe_b64encode(nonce + ciphertext).decode('ascii')
    return token, key_id, created, nonce.hex()


def unseal(token, password, path, supplied_key=None):
    try:
        version, key_id, payload = token.split('.')
        if version != 'bb84v1' or len(key_id) != 32 or len(bytes.fromhex(key_id)) != 16:
            raise ValueError()
        raw = base64.b64decode(payload, altchars=b'-_', validate=True)
        if len(raw) < 28:
            raise ValueError()
    except (ValueError, binascii.Error):
        raise ValueError('Invalid ciphertext token') from None
    nonce, ciphertext = raw[:12], raw[12:]
    db = connect(path)
    try:
        db.execute('BEGIN IMMEDIATE')
        row = db.execute('SELECT created_utc, nonce, salt, wrap_nonce, wrapped_key, consumed_utc FROM messages WHERE id=?', (key_id,)).fetchone()
        if row is None:
            raise ValueError('Unknown key ID')
        created, stored_nonce, salt, wrap_nonce, wrapped, consumed = row
        if consumed is not None:
            raise ValueError('Message already decrypted; key consumed')
        if not secrets.compare_digest(nonce, stored_nonce):
            raise ValueError('Nonce mismatch')
        aad = metadata(key_id, created, nonce)
        try:
            key = decrypt_message(wrapped, derive(password, salt), wrap_nonce, aad)
            if supplied_key is not None and not secrets.compare_digest(key, supplied_key):
                raise ValueError("Key mismatch")
            plaintext = decrypt_message(ciphertext, key, nonce, aad)
        except InvalidTag:
            raise ValueError('Authentication failed: incorrect password or modified data') from None
        db.execute('UPDATE messages SET consumed_utc=?, salt=NULL, wrap_nonce=NULL, wrapped_key=NULL WHERE id=?', (now(), key_id))
        db.execute('COMMIT')
        return plaintext
    finally:
        if db.in_transaction:
            db.rollback()
        db.close()


def list_metadata(path):
    db = connect(path)
    try:
        return [dict(key_id=r[0], created_utc=r[1], nonce=r[2].hex(), consumed_utc=r[3], status='consumed' if r[3] else 'available')
                for r in db.execute('SELECT id,created_utc,nonce,consumed_utc FROM messages ORDER BY created_utc')]
    finally:
        db.close()


def unseal_hex(ciphertext_hex, key_hex, nonce_hex, password, path):
    try:
        ciphertext = bytes.fromhex(ciphertext_hex)
        key = bytes.fromhex(key_hex)
        nonce = bytes.fromhex(nonce_hex)
        if len(ciphertext) < 16 or len(key) != 32 or len(nonce) != 12:
            raise ValueError()
    except ValueError:
        raise ValueError('Invalid ciphertext, key or nonce hex') from None
    db = connect(path)
    try:
        row = db.execute('SELECT id FROM messages WHERE nonce=?', (nonce,)).fetchone()
    finally:
        db.close()
    if row is None:
        raise ValueError('Unknown nonce in vault')
    token = 'bb84v1.' + row[0] + '.' + base64.urlsafe_b64encode(nonce + ciphertext).decode('ascii')
    return unseal(token, password, path, key)
