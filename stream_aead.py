import os
import struct
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

CHUNK_SIZE = 1024 * 1024  # 1 MiB chunks for flat O(1) memory on multi-GB files
NONCE_LEN = 12
TAG_LEN = 16


def write_encrypted_stream(magic: bytes, wrapped_key: bytes, aes_key: bytes, in_path: str, out_path: str) -> None:
    """Writes [magic (4B)][key_len (4B)][wrapped_key][nonce (12B)][ciphertext...][gcm_tag (16B)]."""
    if len(magic) != 4:
        raise ValueError("Magic header must be exactly 4 bytes")

    nonce = os.urandom(NONCE_LEN)
    cipher = Cipher(algorithms.AES(aes_key), modes.GCM(nonce))
    encryptor = cipher.encryptor()
    # Bind the header to GCM AAD so modifying the wrapped key or magic bytes triggers tag failure
    header = magic + struct.pack(">I", len(wrapped_key)) + wrapped_key + nonce
    encryptor.authenticate_additional_data(header)

    with open(in_path, "rb") as fin, open(out_path, "wb") as fout:
        fout.write(header)
        while True:
            chunk = fin.read(CHUNK_SIZE)
            if not chunk:
                break
            fout.write(encryptor.update(chunk))
        fout.write(encryptor.finalize())
        fout.write(encryptor.tag)


def read_encrypted_header(magic: bytes, fin) -> tuple[bytes, bytes, bytes]:
    """Reads and validates header, returning (header_aad, wrapped_key, nonce)."""
    file_magic = fin.read(4)
    if file_magic != magic:
        raise ValueError("Invalid file format or scheme mismatch")

    raw_len = fin.read(4)
    if len(raw_len) != 4:
        raise ValueError("Truncated file header")
    (key_len,) = struct.unpack(">I", raw_len)

    wrapped_key = fin.read(key_len)
    nonce = fin.read(NONCE_LEN)
    if len(wrapped_key) != key_len or len(nonce) != NONCE_LEN:
        raise ValueError("Truncated key or nonce in header")

    header = file_magic + raw_len + wrapped_key + nonce
    return header, wrapped_key, nonce


def decrypt_stream_body(fin, out_path: str, aes_key: bytes, nonce: bytes, header_aad: bytes) -> None:
    """Streams ciphertext up to the trailing 16B GCM tag; removes out_path and raises ValueError on failure."""
    start_pos = fin.tell()
    fin.seek(0, os.SEEK_END)
    end_pos = fin.tell()
    total_ct_and_tag = end_pos - start_pos

    if total_ct_and_tag < TAG_LEN:
        raise ValueError("Ciphertext too short to contain authentication tag")

    ct_len = total_ct_and_tag - TAG_LEN
    fin.seek(start_pos + ct_len)
    tag = fin.read(TAG_LEN)
    fin.seek(start_pos)

    cipher = Cipher(algorithms.AES(aes_key), modes.GCM(nonce, tag))
    decryptor = cipher.decryptor()
    decryptor.authenticate_additional_data(header_aad)

    try:
        with open(out_path, "wb") as fout:
            remaining = ct_len
            while remaining > 0:
                to_read = min(CHUNK_SIZE, remaining)
                chunk = fin.read(to_read)
                if not chunk:
                    raise ValueError("Unexpected EOF while reading ciphertext")
                fout.write(decryptor.update(chunk))
                remaining -= len(chunk)
            fout.write(decryptor.finalize())
    except Exception as exc:
        if os.path.exists(out_path):
            os.remove(out_path)
        raise ValueError("Decryption failed: wrong key or corrupted file") from exc