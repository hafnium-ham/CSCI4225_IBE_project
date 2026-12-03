import os
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from stream_aead import decrypt_stream_body, read_encrypted_header, write_encrypted_stream

MAGIC = b"RSA1"
AES_KEY_LEN = 32  # AES-256


def rsa_keygen(bits: int = 2048):
    priv = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    pub = priv.public_key()
    return pub, priv


def rsa_encrypt_file(public_key, in_path: str, out_path: str) -> None:
    aes_key = os.urandom(AES_KEY_LEN)
    wrapped_key = public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    write_encrypted_stream(MAGIC, wrapped_key, aes_key, in_path, out_path)


def rsa_decrypt_file(private_key, in_path: str, out_path: str) -> None:
    """Raises ValueError on a wrong key or a changed file."""
    with open(in_path, "rb") as fin:
        header_aad, wrapped_key, nonce = read_encrypted_header(MAGIC, fin)
        try:
            aes_key = private_key.decrypt(
                wrapped_key,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None,
                ),
            )
        except Exception as exc:
            raise ValueError("RSA key unwrap failed: wrong key or corrupted header") from exc

        if len(aes_key) != AES_KEY_LEN:
            raise ValueError("Invalid unwrapped session key length")

        decrypt_stream_body(fin, out_path, aes_key, nonce, header_aad)