"""Cost of the individual IBE operations, and our IBE vs Charm's. Writes ops_results.json.
Run: python3 bench_ops.py   (then python3 plot_ops.py and python3 opcounts.py)"""
import json
import os
import sys
import statistics
import time
from pathlib import Path

from charm.schemes.ibenc.ibenc_bf01 import IBE_BonehFranklin
from charm.toolbox.pairinggroup import PairingGroup, ZR, G1, pair

from ibe_bf import BonehFranklinIBE

ID = "alice@nmsu.edu"
MSG_LEN = 32
PARAMS = Path(__file__).parent / "params"

# name: (Charm curve name or param file, is it a file?, rbits, qbits, security bits)
# The param files were made with PBC's `genaparam rbits qbits` (Type A, prime order).
CURVES = {
    "SS512": ("SS512", False, 160, 512, 80),
    "A1024": (str(PARAMS / "a_1024.param"), True, 224, 1024, 112),
    "A1536": (str(PARAMS / "a_1536.param"), True, 256, 1536, 128),
}


def load_groups():
    """Keep the returned groups alive: Charm crashes if a group is freed while elements
    made from it still exist."""
    return {name: PairingGroup(c[0], param_file=c[1]) for name, c in CURVES.items()}


def time_it(fn, trials):
    """Median wall-clock time of fn() in seconds."""
    times = []
    for _ in range(trials):
        start = time.perf_counter()
        fn()
        times.append(time.perf_counter() - start)
    return statistics.median(times)


TRIALS = 100


def bench_primitives(group, trials=TRIALS):
    """Seconds for the four operations Boneh-Franklin is built from (symmetric pairings only)."""
    P = group.random(G1)
    a = group.random(ZR)
    g = pair(P, P)
    return {
        "pairing": time_it(lambda: pair(P, P), trials),
        "g1_mul": time_it(lambda: a * P, trials),
        "gt_exp": time_it(lambda: g ** a, trials),
        "hash_g1": time_it(lambda: group.hash(ID, G1), trials),
    }


def bench_charm(group, trials=TRIALS):
    """Our BonehFranklinIBE against Charm's IBE_BonehFranklin: same curve, 32-byte message.
    The message starts with a nonzero byte because Charm's scheme fails on a leading 0x00."""
    msg = b"\x01" + os.urandom(MSG_LEN - 1)
    ours = BonehFranklinIBE(group)
    charm = IBE_BonehFranklin(group)  # keeps `group` in a module global
    ours_pk, ours_mk = ours.setup()
    charm_pk, charm_mk = charm.setup()
    ours_sk = ours.extract(ours_mk, ID)
    charm_sk = charm.extract(charm_mk, ID)
    ours_ct = ours.encrypt(ours_pk, ID, msg)
    charm_ct = charm.encrypt(charm_pk, ID, msg)
    steps = {
        "setup": (lambda: ours.setup(), lambda: charm.setup()),
        "extract": (lambda: ours.extract(ours_mk, ID), lambda: charm.extract(charm_mk, ID)),
        "encrypt": (lambda: ours.encrypt(ours_pk, ID, msg), lambda: charm.encrypt(charm_pk, ID, msg)),
        "decrypt": (lambda: ours.decrypt(ours_pk, ours_sk, ours_ct), lambda: charm.decrypt(charm_pk, charm_sk, charm_ct)),
    }
    return {name: {"ours_s": time_it(a, trials), "charm_s": time_it(b, trials)} for name, (a, b) in steps.items()}


def main(groups, out_path="ops_results.json"):
    results = {
        "curves": {n: {"rbits": c[2], "qbits": c[3], "security": c[4]} for n, c in CURVES.items()},
        "primitives": {}, "charm": {}, "trials": TRIALS,
    }
    for name, group in groups.items():
        print(name, flush=True)
        results["primitives"][name] = bench_primitives(group)
        results["charm"][name] = bench_charm(group)
    with open(out_path, "w") as f:
        json.dump(results, f, indent=2)
    print("wrote", out_path)


if __name__ == "__main__":
    GROUPS = load_groups()  # module level on purpose: see load_groups
    main(GROUPS)
    sys.stdout.flush()
    os._exit(0)  # skip interpreter teardown: Charm can segfault while freeing pairing groups (seen on macOS)
