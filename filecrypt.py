import os
import struct

from stream_aead import decrypt_stream_body, read_encrypted_header, write_encrypted_stream

MAGIC = b"IBE1"
AES_KEY_LEN = 32


def _pack_ibe_ct(group, ct: dict) -> bytes:
    u_bytes = group.serialize(ct["U"])
    v_bytes = ct["V"]
    w_bytes = ct["W"]
    return (
        struct.pack(">III", len(u_bytes), len(v_bytes), len(w_bytes))
        + u_bytes
        + v_bytes
        + w_bytes
    )


def _unpack_ibe_ct(group, blob: bytes) -> dict:
    if len(blob) < 12:
        raise ValueError("Corrupted IBE ciphertext header")
    u_len, v_len, w_len = struct.unpack(">III", blob[:12])
    offset = 12
    if len(blob) != offset + u_len + v_len + w_len:
        raise ValueError("Truncated IBE ciphertext components")

    u_bytes = blob[offset : offset + u_len]
    offset += u_len
    v_bytes = blob[offset : offset + v_len]
    offset += v_len
    w_bytes = blob[offset : offset + w_len]

    return {
        "U": group.deserialize(u_bytes),
        "V": v_bytes,
        "W": w_bytes,
    }


def encrypt_file(ibe, pk, identity: str, in_path: str, out_path: str) -> None:
    aes_key = os.urandom(AES_KEY_LEN)
    ct = ibe.encrypt(pk, identity, aes_key)
    wrapped_key = _pack_ibe_ct(ibe.group, ct)
    write_encrypted_stream(MAGIC, wrapped_key, aes_key, in_path, out_path)


def decrypt_file(ibe, pk, sk, in_path: str, out_path: str) -> None:
    """Raises ValueError on a wrong key or a changed file."""
    with open(in_path, "rb") as fin:
        header_aad, wrapped_key, nonce = read_encrypted_header(MAGIC, fin)
        try:
            ct = _unpack_ibe_ct(ibe.group, wrapped_key)
            aes_key = ibe.decrypt(pk, sk, ct)
        except Exception as exc:
            raise ValueError("IBE key unwrap failed: wrong key or corrupted header") from exc

        if aes_key is None or len(aes_key) != AES_KEY_LEN:
            raise ValueError("IBE decryption failed: wrong identity key or invalid ciphertext")

        decrypt_stream_body(fin, out_path, aes_key, nonce, header_aad)