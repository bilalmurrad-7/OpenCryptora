from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import os
import re
import secrets
from pathlib import Path
from typing import Any

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

FILE_MAGIC = b"CRYPTOR1"
FILE_MAGIC_V2 = b"CRYPTOR2"
FILE_MAGIC_V3 = b"CRYPTOR3"
FILE_AAD = b"Cryptora encrypted file format v1"
WRAP_PASSWORD_AAD = b"Cryptora master-key wrapper: password v1"
WRAP_RECOVERY_AAD = b"Cryptora master-key wrapper: recovery v1"
NONCE_LEN = 12
TAG_LEN = 16
CHUNK_SIZE = 1024 * 1024
ARGON_TIME_COST = 3
ARGON_MEMORY_KIB = 64 * 1024
ARGON_PARALLELISM = 2
ARGON_HASH_LEN = 32

class CryptoraError(Exception):
    """Expected, user-safe application error."""

class SourceChangedError(CryptoraError):
    pass

def b64e(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")

def b64d(value: str) -> bytes:
    try:
        return base64.b64decode(value.encode("ascii"), validate=True)
    except (ValueError, UnicodeError, binascii.Error) as exc:
        raise CryptoraError("Die Tresor-Konfiguration ist beschädigt.") from exc

def derive_subkey(master_key: bytes, context: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"Cryptora v1 " + context).derive(master_key)

def derive_key(secret: bytes, salt: bytes, parameters: dict[str, Any] | None = None) -> bytes:
    params = parameters or {}
    name = params.get("name", "argon2id")
    time_cost = int(params.get("time_cost", ARGON_TIME_COST))
    memory_kib = int(params.get("memory_kib", ARGON_MEMORY_KIB))
    parallelism = int(params.get("parallelism", ARGON_PARALLELISM))
    version = int(params.get("version", 19))
    # Bound parameters read from config.json to avoid unbounded resource use.
    if name != "argon2id" or not (1 <= time_cost <= 10) or not (19 * 1024 <= memory_kib <= 128 * 1024):
        raise CryptoraError("Ungültige Argon2id-Parameter in der Tresor-Konfiguration.")
    if not (1 <= parallelism <= 4) or version != 19:
        raise CryptoraError("Ungültige Argon2id-Parameter in der Tresor-Konfiguration.")
    return hash_secret_raw(
        secret=secret,
        salt=salt,
        time_cost=time_cost,
        memory_cost=memory_kib,
        parallelism=parallelism,
        hash_len=ARGON_HASH_LEN,
        type=Type.ID,
        version=version,
    )

def create_wrapper(secret: bytes, master_key: bytes, aad: bytes) -> dict[str, Any]:
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(NONCE_LEN)
    kdf_parameters = {
        "name": "argon2id",
        "time_cost": ARGON_TIME_COST,
        "memory_kib": ARGON_MEMORY_KIB,
        "parallelism": ARGON_PARALLELISM,
        "version": 19,
    }
    wrapping_key = derive_key(secret, salt, kdf_parameters)
    wrapped = AESGCM(wrapping_key).encrypt(nonce, master_key, aad)
    return {"salt": b64e(salt), "nonce": b64e(nonce), "wrapped": b64e(wrapped), "kdf": kdf_parameters}

def open_wrapper(secret: bytes, wrapper: dict[str, Any], aad: bytes) -> bytes:
    try:
        salt = b64d(wrapper["salt"])
        nonce = b64d(wrapper["nonce"])
        wrapped = b64d(wrapper["wrapped"])
        if len(salt) != 16 or len(nonce) != NONCE_LEN:
            raise CryptoraError("Die Tresor-Konfiguration ist beschädigt.")
        wrapping_key = derive_key(secret, salt, wrapper.get("kdf"))
        master_key = AESGCM(wrapping_key).decrypt(nonce, wrapped, aad)
        if len(master_key) != 32:
            raise CryptoraError("Ungültiger Tresor-Schlüssel.")
        return master_key
    except InvalidTag as exc:
        raise CryptoraError("Zugangsdaten sind nicht korrekt.") from exc
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        raise CryptoraError("Die Tresor-Konfiguration ist beschädigt.") from exc

def new_recovery_key() -> tuple[bytes, str]:
    raw = secrets.token_bytes(32)
    encoded = base64.b32encode(raw).decode("ascii").rstrip("=")
    grouped = "-".join(encoded[i:i + 4] for i in range(0, len(encoded), 4))
    return raw, grouped

def parse_recovery_key(text: str) -> bytes:
    compact = "".join(ch for ch in text.upper() if ch not in "- \t\r\n")
    if len(compact) != 52:
        raise CryptoraError("Der Generalschlüssel hat nicht das richtige Format.")
    try:
        raw = base64.b32decode(compact + "====")
    except (binascii.Error, ValueError) as exc:
        raise CryptoraError("Der Generalschlüssel hat nicht das richtige Format.") from exc
    if len(raw) != 32:
        raise CryptoraError("Der Generalschlüssel hat nicht das richtige Format.")
    return raw

def stat_signature(path: Path) -> tuple[int, int, int]:
    info = path.stat()
    return (info.st_size, info.st_mtime_ns, getattr(info, "st_ino", 0))

def file_aad_for_object_id(object_id: str) -> bytes:
    if not re.fullmatch(r"[0-9a-f]{32}", str(object_id)):
        raise CryptoraError("Ungültige Objekt-ID für die Dateiverschlüsselung.")
    return FILE_AAD + b"|object-id|" + str(object_id).encode("ascii")

def _aad_from_file_header(magic: bytes, object_id: str | None) -> bytes:
    if magic == FILE_MAGIC:
        return FILE_AAD
    if magic in (FILE_MAGIC_V2, FILE_MAGIC_V3):
        if object_id is None:
            raise CryptoraError("Diese Datei ist an eine Tresor-Objekt-ID gebunden. Die Objekt-ID fehlt.")
        return file_aad_for_object_id(str(object_id))
    raise CryptoraError("Unbekanntes Cryptora-Dateiformat.")


def derive_file_key(master_key: bytes, magic: bytes, object_id: str | None = None) -> bytes:
    """Use a per-object HKDF subkey for V3; retain V1/V2 compatibility."""
    if magic == FILE_MAGIC_V3:
        if object_id is None:
            raise CryptoraError("Für das Dateiformat V3 fehlt die Objekt-ID.")
        identifier = str(object_id)
        if not re.fullmatch(r"[0-9a-f]{32}", identifier):
            raise CryptoraError("Ungültige Objekt-ID für die Dateischlüssel-Ableitung.")
        return derive_subkey(master_key, b"file-encryption-v3|" + identifier.encode("ascii"))
    if magic in (FILE_MAGIC, FILE_MAGIC_V2):
        return derive_subkey(master_key, b"file-encryption")
    raise CryptoraError("Unbekanntes Cryptora-Dateiformat.")

def encrypt_file(source: Path, destination: Path, master_key: bytes, object_id: str | None = None) -> dict[str, Any]:
    """Stream-encrypt one file, then detect changes during the read."""
    before = stat_signature(source)
    nonce = secrets.token_bytes(NONCE_LEN)
    magic = FILE_MAGIC_V3 if object_id is not None else FILE_MAGIC
    file_key = derive_file_key(master_key, magic, object_id)
    encryptor = Cipher(algorithms.AES(file_key), modes.GCM(nonce)).encryptor()
    aad = file_aad_for_object_id(object_id) if object_id is not None else FILE_AAD
    encryptor.authenticate_additional_data(aad)
    digest = hashlib.sha256()
    total = 0
    destination.parent.mkdir(parents=True, exist_ok=True)
    try:
        with source.open("rb") as src, destination.open("xb") as dst:
            dst.write(magic)
            dst.write(nonce)
            while True:
                chunk = src.read(CHUNK_SIZE)
                if not chunk:
                    break
                total += len(chunk)
                digest.update(chunk)
                encrypted = encryptor.update(chunk)
                if encrypted:
                    dst.write(encrypted)
            final = encryptor.finalize()
            if final:
                dst.write(final)
            dst.write(encryptor.tag)
            dst.flush()
            os.fsync(dst.fileno())
        after = stat_signature(source)
        if before != after or total != before[0]:
            raise SourceChangedError(f"'{source.name}' wurde während des Imports verändert. Die Originaldatei bleibt erhalten.")
        return {"size": total, "sha256": digest.hexdigest(), "source_signature": before}
    except Exception:
        destination.unlink(missing_ok=True)
        raise

def decrypt_file_to_bytes(source: Path, master_key: bytes, max_bytes: int = 64 * 1024 * 1024, object_id: str | None = None) -> bytes:
    """Authenticate and decrypt a bounded file into memory (never a plaintext temp file)."""
    file_size = source.stat().st_size
    header_size = len(FILE_MAGIC) + NONCE_LEN
    if file_size < header_size + TAG_LEN:
        raise CryptoraError("Die verschlüsselte Datei ist unvollständig.")
    plain_size = file_size - header_size - TAG_LEN
    if plain_size > max_bytes:
        raise CryptoraError(f"Die Datei ist für die integrierte Vorschau zu groß (Limit: {max_bytes // (1024 * 1024)} MB).")
    with source.open("rb") as stream:
        magic = stream.read(len(FILE_MAGIC))
        aad = _aad_from_file_header(magic, object_id)
        nonce = stream.read(NONCE_LEN)
        ciphertext_len = file_size - header_size - TAG_LEN
        file_key = derive_file_key(master_key, magic, object_id)
        decryptor = Cipher(algorithms.AES(file_key), modes.GCM(nonce)).decryptor()
        decryptor.authenticate_additional_data(aad)
        chunks: list[bytes] = []
        remaining = ciphertext_len
        while remaining:
            chunk = stream.read(min(CHUNK_SIZE, remaining))
            if not chunk:
                raise CryptoraError("Eine verschlüsselte Datei ist unvollständig.")
            remaining -= len(chunk)
            plain = decryptor.update(chunk)
            if plain:
                chunks.append(plain)
        tag = stream.read(TAG_LEN)
        if len(tag) != TAG_LEN or stream.read(1):
            raise CryptoraError("Eine verschlüsselte Datei hat ein ungültiges Format.")
        try:
            final = decryptor.finalize_with_tag(tag)
        except InvalidTag as exc:
            raise CryptoraError("Die Authentifizierungsprüfung der verschlüsselten Datei ist fehlgeschlagen.") from exc
        if final:
            chunks.append(final)
    return b"".join(chunks)

def encrypt_bytes_to_file(data: bytes, destination: Path, master_key: bytes, object_id: str | None = None) -> dict[str, Any]:
    """Encrypt in-memory edited content in the same authenticated file format."""
    nonce = secrets.token_bytes(NONCE_LEN)
    magic = FILE_MAGIC_V3 if object_id is not None else FILE_MAGIC
    file_key = derive_file_key(master_key, magic, object_id)
    encryptor = Cipher(algorithms.AES(file_key), modes.GCM(nonce)).encryptor()
    aad = file_aad_for_object_id(object_id) if object_id is not None else FILE_AAD
    encryptor.authenticate_additional_data(aad)
    destination.parent.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(data).hexdigest()
    try:
        with destination.open("xb") as stream:
            stream.write(magic)
            stream.write(nonce)
            for offset in range(0, len(data), CHUNK_SIZE):
                encrypted = encryptor.update(data[offset:offset + CHUNK_SIZE])
                if encrypted:
                    stream.write(encrypted)
            final = encryptor.finalize()
            if final:
                stream.write(final)
            stream.write(encryptor.tag)
            stream.flush()
            os.fsync(stream.fileno())
        return {"size": len(data), "sha256": digest}
    except Exception:
        destination.unlink(missing_ok=True)
        raise

def verify_encrypted_file(path: Path, master_key: bytes, expected_hash: str | None = None, object_id: str | None = None) -> dict[str, Any]:
    """Authenticate and hash a ciphertext without writing plaintext to disk."""
    file_size = path.stat().st_size
    header_size = len(FILE_MAGIC) + NONCE_LEN
    if file_size < header_size + TAG_LEN:
        raise CryptoraError("Eine verschlüsselte Datei ist unvollständig.")
    with path.open("rb") as stream:
        magic = stream.read(len(FILE_MAGIC))
        aad = _aad_from_file_header(magic, object_id)
        nonce = stream.read(NONCE_LEN)
        if len(nonce) != NONCE_LEN:
            raise CryptoraError("Eine verschlüsselte Datei ist unvollständig.")
        ciphertext_len = file_size - header_size - TAG_LEN
        file_key = derive_file_key(master_key, magic, object_id)
        decryptor = Cipher(algorithms.AES(file_key), modes.GCM(nonce)).decryptor()
        decryptor.authenticate_additional_data(aad)
        digest = hashlib.sha256()
        total = 0
        remaining = ciphertext_len
        while remaining:
            chunk = stream.read(min(CHUNK_SIZE, remaining))
            if not chunk:
                raise CryptoraError("Eine verschlüsselte Datei ist unvollständig.")
            remaining -= len(chunk)
            plain = decryptor.update(chunk)
            digest.update(plain)
            total += len(plain)
        tag = stream.read(TAG_LEN)
        if len(tag) != TAG_LEN or stream.read(1):
            raise CryptoraError("Eine verschlüsselte Datei hat ein ungültiges Format.")
        try:
            decryptor.finalize_with_tag(tag)
        except InvalidTag as exc:
            raise CryptoraError("Die Authentifizierungsprüfung der verschlüsselten Datei ist fehlgeschlagen.") from exc
    actual_hash = digest.hexdigest()
    if expected_hash is not None and not hmac.compare_digest(actual_hash, expected_hash):
        raise CryptoraError("Die Integritätsprüfung einer Datei ist fehlgeschlagen.")
    return {"size": total, "sha256": actual_hash}
