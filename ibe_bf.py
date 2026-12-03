import hashlib
import os
import struct
from charm.toolbox.pairinggroup import G1, G2, GT, ZR, pair

SIGMA_LEN = 32
MAGIC_IBE = b"BFI1"


def _xof(domain: bytes, seed: bytes, length: int) -> bytes:
    """Expands seed into `length` pseudorandom bytes using SHAKE-256."""
    if length <= 0:
        return b""
    shake = hashlib.shake_256()
    shake.update(domain)
    shake.update(struct.pack(">I", len(seed)))
    shake.update(seed)
    return shake.digest(length)


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    """XORs two equal-length byte strings."""
    return bytes(x ^ y for x, y in zip(a, b))


class BonehFranklinIBE:
    """Boneh-Franklin FullIdent IBE supporting symmetric and asymmetric Charm pairings."""

    def __init__(self, group):
        self.group = group
        self._is_asymmetric = self._detect_asymmetric()

    def _detect_asymmetric(self) -> bool:
        """Detects whether the pairing group requires distinct (G1, G2) operands."""
        try:
            g1_test = self.group.random(G1)
            g2_test = self.group.random(G2)
            pair(g1_test, g2_test)
            try:
                pair(g1_test, g1_test)
                return False
            except Exception:
                return True
        except Exception:
            return False

    def _hash_id_to_g1(self, identity: bytes) -> object:
        """Maps an identity byte string deterministically to an element in G1."""
        return self.group.hash(identity, G1)

    def setup(self):
        """Generates public parameters `pk` and master secret `mk`."""
        p_group = G2 if self._is_asymmetric else G1
        P = self.group.random(p_group)
        s = self.group.random(ZR)
        P_pub = P ** s
        pk = {"P": P, "P_pub": P_pub, "is_asymmetric": self._is_asymmetric}
        mk = {"s": s, "P": P, "P_pub": P_pub, "is_asymmetric": self._is_asymmetric}
        return pk, mk

    def extract(self, mk, identity):
        """Extracts private key `d_id` for `identity` using master key `mk`."""
        if isinstance(identity, str):
            identity = identity.encode("utf-8")
        Q_id = self._hash_id_to_g1(identity)
        d_id = Q_id ** mk["s"]
        return {"d_id": d_id, "Q_id": Q_id}

    def H2(self, gt_elem, n: int) -> bytes:
        """Hashes a GT element into `n` bytes."""
        gt_bytes = self.group.serialize(gt_elem)
        return _xof(b"BF-IBE-H2", gt_bytes, n)

    def H3(self, sigma: bytes, msg: bytes):
        """Hashes `(sigma, msg)` into `ZR`."""
        if isinstance(msg, str):
            msg = msg.encode("utf-8")
        return self.group.hash((sigma, msg), ZR)

    def H4(self, sigma: bytes, n: int) -> bytes:
        """Expands `sigma` into an `n`-byte stream mask."""
        return _xof(b"BF-IBE-H4", sigma, n)

    def encrypt(self, pk, identity, msg):
        """Encrypts `msg` under `identity` and public parameters `pk`."""
        if isinstance(identity, str):
            identity = identity.encode("utf-8")
        if isinstance(msg, str):
            msg = msg.encode("utf-8")
        if not isinstance(msg, (bytes, bytearray)):
            msg = bytes(msg)
        msg_bytes = bytes(msg)

        Q_id = self._hash_id_to_g1(identity)
        sigma = os.urandom(SIGMA_LEN)
        r = self.H3(sigma, msg_bytes)

        U = pk["P"] ** r
        if pk.get("is_asymmetric", self._is_asymmetric):
            g_id = pair(Q_id, pk["P_pub"])
        else:
            g_id = pair(Q_id, pk["P_pub"])

        V = _xor_bytes(sigma, self.H2(g_id ** r, len(sigma)))
        W = _xor_bytes(msg_bytes, self.H4(sigma, len(msg_bytes)))

        return {"U": U, "V": V, "W": W}

    def decrypt(self, pk, sk, ct):
        """Decrypts `ct` using `pk` and user secret key `sk`, or returns `None` if invalid."""
        try:
            U = ct["U"]
            V = ct["V"]
            W = ct["W"]
            if not isinstance(V, (bytes, bytearray)) or not isinstance(W, (bytes, bytearray)):
                return None
        except (KeyError, TypeError):
            return None

        try:
            if pk.get("is_asymmetric", self._is_asymmetric):
                pairing_val = pair(sk["d_id"], U)
            else:
                pairing_val = pair(U, sk["d_id"])

            sigma = _xor_bytes(bytes(V), self.H2(pairing_val, len(V)))
            msg = _xor_bytes(bytes(W), self.H4(sigma, len(W)))
            r_check = self.H3(sigma, msg)

            if (pk["P"] ** r_check) != U:
                return None
            return msg
        except Exception:
            return None

class BonehFranklinBasic(BonehFranklinIBE):
    """BasicIdent (CPA-secure only). Same setup/extract/H2 as FullIdent, but no check on U,
    so a changed ciphertext decrypts to garbage instead of returning None."""

    def encrypt(self, pk, identity, msg):
        if isinstance(identity, str):
            identity = identity.encode("utf-8")
        msg = bytes(msg)
        Q_id = self._hash_id_to_g1(identity)
        r = self.group.random(ZR)
        g_id = pair(Q_id, pk["P_pub"])
        return {"U": pk["P"] ** r, "V": _xor_bytes(msg, self.H2(g_id ** r, len(msg)))}

    def decrypt(self, pk, sk, ct):
        if pk.get("is_asymmetric", self._is_asymmetric):
            value = pair(sk["d_id"], ct["U"])
        else:
            value = pair(ct["U"], sk["d_id"])
        return _xor_bytes(ct["V"], self.H2(value, len(ct["V"])))
