import hashlib
import secrets
import struct
from charm.toolbox.integergroup import IntegerGroup

from stream_aead import decrypt_stream_body, read_encrypted_header, write_encrypted_stream

MAGIC = b"ELG1"
AES_KEY_LEN = 32

_PARAM_CACHE: dict[int, tuple[IntegerGroup, int]] = {}


def _int_to_bytes(val: int) -> bytes:
    """Serializes a non-negative Python int to big-endian bytes."""
    val = int(val)
    if val < 0:
        raise ValueError("Cannot serialize negative integer")
    length = max(1, (val.bit_length() + 7) // 8)
    return val.to_bytes(length, "big")


def _bytes_to_int(data: bytes) -> int:
    """Deserializes big-endian bytes into a non-negative Python int."""
    if not data:
        raise ValueError("Empty integer byte buffer")
    return int.from_bytes(data, "big")


def _rand_exponent(group: IntegerGroup) -> int:
    """Samples a secret exponent in [1, q - 1] (or [1, p - 2] if q is missing)."""
    q_val = getattr(group, "q", None)
    if q_val is not None and int(q_val) > 2:
        return secrets.randbelow(int(q_val) - 1) + 1
    p_int = int(group.p)
    if p_int <= 3:
        return 1
    return secrets.randbelow(p_int - 2) + 1


def elgamal_paramgen(bits: int = 2048) -> tuple[IntegerGroup, int]:
    """Generates (and caches in-process) a safe-prime group and generator g as Python ints."""
    bits = int(bits)
    if bits not in _PARAM_CACHE:
        print(f"[paramgen] Sampling {bits}-bit safe prime (this can take 5-60s)...", flush=True)
        group = IntegerGroup()
        group.paramgen(bits)
        g_elem = group.randomGen()
        g_int = int(g_elem)
        group.g = g_int
        _PARAM_CACHE[bits] = (group, g_int)
    return _PARAM_CACHE[bits]


def elgamal_keygen(
    bits: int = 2048,
    group: IntegerGroup | None = None,
    g: int | None = None,
) -> tuple[dict, dict]:
    """Generates (public_key, private_key) dicts for hybrid ElGamal-KEM + AES-256-GCM."""
    if group is None:
        group, g = elgamal_paramgen(bits)
    elif g is None:
        raw_g = getattr(group, "g", None)
        if raw_g is None:
            raw_g = group.randomGen()
        g = int(raw_g)
        group.g = g
    else:
        g = int(g)
        group.g = g

    p_int = int(group.p)
    x = _rand_exponent(group)
    h = pow(g, x, p_int)

    pub = {"group": group, "g": g, "h": h, "p": p_int}
    priv = {"group": group, "g": g, "x": x, "h": h, "p": p_int}
    return pub, priv


def _derive_aes_key(c1: int, shared_secret: int) -> bytes:
    """Derives a 256-bit symmetric key from ephemeral c1 and shared secret Z."""
    digest = hashlib.sha256()
    digest.update(b"ELGAMAL-KEM-AES256-GCM")
    digest.update(_int_to_bytes(c1))
    digest.update(_int_to_bytes(shared_secret))
    return digest.digest()[:AES_KEY_LEN]


def elgamal_encrypt_file(public_key: dict, in_path: str, out_path: str) -> None:
    """Encrypts a file using ephemeral ElGamal key encapsulation + streaming AES-256-GCM."""
    group = public_key["group"]
    p_int = int(public_key.get("p") or group.p)
    raw_g = public_key.get("g")
    if raw_g is None:
        raw_g = getattr(group, "g", None)
    if raw_g is None:
        raise ValueError("Missing generator g in ElGamal public key")
    g = int(raw_g)
    h = int(public_key["h"])

    y = _rand_exponent(group)
    c1 = pow(g, y, p_int)
    shared_secret = pow(h, y, p_int)

    aes_key = _derive_aes_key(c1, shared_secret)
    c1_bytes = _int_to_bytes(c1)
    wrapped_key = struct.pack(">I", len(c1_bytes)) + c1_bytes

    write_encrypted_stream(MAGIC, wrapped_key, aes_key, in_path, out_path)


def elgamal_decrypt_file(private_key: dict, in_path: str, out_path: str) -> None:
    """Decrypts an ElGamal-encrypted stream; raises ValueError on wrong key or tampering."""
    group = private_key["group"]
    p_int = int(private_key.get("p") or group.p)
    x = int(private_key["x"])

    with open(in_path, "rb") as fin:
        header_aad, wrapped_key, nonce = read_encrypted_header(MAGIC, fin)
        if len(wrapped_key) < 4:
            raise ValueError("Corrupted ElGamal wrapped key header")
        (c1_len,) = struct.unpack(">I", wrapped_key[:4])
        c1_bytes = wrapped_key[4:]
        if len(c1_bytes) != c1_len:
            raise ValueError("Truncated ElGamal ephemeral component c1")

        try:
            c1 = _bytes_to_int(c1_bytes)
            if not (1 <= c1 < p_int):
                raise ValueError("ElGamal element c1 outside valid range [1, p - 1]")
            shared_secret = pow(c1, x, p_int)
        except Exception as exc:
            raise ValueError("ElGamal decryption failed") from exc

        aes_key = _derive_aes_key(c1, shared_secret)
        decrypt_stream_body(fin, out_path, aes_key, nonce, header_aad)