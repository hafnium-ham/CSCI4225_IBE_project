"""Where does the time go in our IBE and in Charm's? Run: python3 profile_charm.py
Prints a profile of encrypt and decrypt for both, then times two optimizations."""
import ast
import cProfile
import os
import sys
import pstats

from charm.schemes.ibenc.ibenc_bf01 import IBE_BonehFranklin
from charm.toolbox.pairinggroup import PairingGroup, ZR, G1, pair
from charm.toolbox.pairingcurves import params

from bench_ops import ID, time_it
from bench_ops import MSG_LEN
from ibe_bf import BonehFranklinIBE, _xor_bytes as xor
from pure_ec import affine_mul, jacobian_mul

N = 300


def profile(name, fn):
    prof = cProfile.Profile()
    prof.enable()
    for _ in range(N):
        fn()
    prof.disable()
    print("\n=== %s (%d calls) ===" % (name, N))
    pstats.Stats(prof).sort_stats("tottime").print_stats(6)


def main():
    group = PairingGroup("SS512")
    msg = b"\x01" + os.urandom(MSG_LEN - 1)
    ours = BonehFranklinIBE(group)
    charm = IBE_BonehFranklin(group)
    pk, mk = ours.setup()
    sk = ours.extract(mk, ID)
    cpk, cmk = charm.setup()
    csk = charm.extract(cmk, ID)
    ct = ours.encrypt(pk, ID, msg)
    cct = charm.encrypt(cpk, ID, msg)

    profile("ours encrypt", lambda: ours.encrypt(pk, ID, msg))
    profile("charm encrypt", lambda: charm.encrypt(cpk, ID, msg))
    profile("ours decrypt", lambda: ours.decrypt(pk, sk, ct))
    profile("charm decrypt", lambda: charm.decrypt(cpk, csk, cct))

    # Experiment 1: Charm's decrypt also checks that U is in the group.
    U = ct["U"]
    print("\ngroup.ismember(U): %.3f ms" % (time_it(lambda: group.ismember(U), 300) * 1e3))

    # Experiment 2: encrypt to the same identity many times. Q_id and g_id only depend
    # on the identity, so compute them once. Also try Charm's fixed-base tables (initPP).
    Q_id = group.hash(ID, G1)
    g_id = pair(Q_id, pk["P_pub"])
    P = pk["P"]

    def encrypt_cached():
        sigma = os.urandom(MSG_LEN)
        r = ours.H3(sigma, msg)
        return {"U": r * P, "V": xor(sigma, ours.H2(g_id ** r, MSG_LEN)), "W": xor(msg, ours.H4(sigma, MSG_LEN))}

    t_plain = time_it(lambda: ours.encrypt(pk, ID, msg), 300)
    t_cached = time_it(encrypt_cached, 300)
    P.initPP()
    g_id.initPP()
    t_pp = time_it(encrypt_cached, 300)
    print("\nencrypt, no tricks:                 %.3f ms" % (t_plain * 1e3))
    print("encrypt, Q_id and g_id cached:      %.3f ms" % (t_cached * 1e3))
    print("encrypt, cached + initPP tables:    %.3f ms" % (t_pp * 1e3))

    # Experiment 3: one G1 scalar multiplication in plain Python vs PBC.
    q = int(dict(line.split(None, 1) for line in params["SS512"].splitlines())["q"])
    a = group.random(ZR)
    x, y = (int(v) for v in ast.literal_eval(str(P)))
    k = int(a)
    assert affine_mul(k, (x, y), q) == jacobian_mul(k, (x, y), q) == tuple(int(v) for v in ast.literal_eval(str(a * P)))
    print("\nG1 scalar mult, plain Python affine:   %.3f ms" % (time_it(lambda: affine_mul(k, (x, y), q), 100) * 1e3))
    print("G1 scalar mult, plain Python Jacobian: %.3f ms" % (time_it(lambda: jacobian_mul(k, (x, y), q), 100) * 1e3))
    print("G1 scalar mult, Charm (PBC):           %.3f ms" % (time_it(lambda: a * P, 100) * 1e3))


if __name__ == "__main__":
    main()
    sys.stdout.flush()
    os._exit(0)  # skip interpreter teardown: Charm can segfault while freeing pairing groups (seen on macOS)
