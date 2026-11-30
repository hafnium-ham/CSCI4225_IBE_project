"""Operation counts for our Boneh-Franklin IBE, and what they predict.
Run `python3 bench_ops.py` first, then `python3 opcounts.py` (prints markdown tables).

H1 = hash to G1, P = pairing, M1 = scalar multiplication in G1, ET = exponentiation in GT.
Hashes to Zr, SHA-256 and XOR are left out: they cost microseconds."""
import json
import math

COUNTS = {  # FullIdent; BasicIdent is the same except decrypt is just P
    "setup": {"M1": 1},
    "extract": {"H1": 1, "M1": 1},
    "encrypt": {"H1": 1, "P": 1, "M1": 1, "ET": 1},
    "decrypt": {"P": 1, "M1": 1},
}
PRIM = {"H1": "hash_g1", "P": "pairing", "M1": "g1_mul", "ET": "gt_exp"}


def predict(counts, prim):
    return sum(n * prim[PRIM[op]] for op, n in counts.items())


def fmt(counts):
    return " + ".join("%d %s" % (n, op) for op, n in counts.items())


def main():
    r = json.load(open("ops_results.json"))
    print("| algorithm | operations | " + " | ".join("%s predicted / measured (ms)" % c for c in r["primitives"]) + " |")
    print("|---|---|" + "---|" * len(r["primitives"]))
    for alg, counts in COUNTS.items():
        cells = []
        for c, prim in r["primitives"].items():
            cells.append("%.1f / %.1f" % (predict(counts, prim) * 1e3, r["charm"][c][alg]["ours_s"] * 1e3))
        print("| %s | %s | %s |" % (alg, fmt(counts), " | ".join(cells)))

    print("\nGrowth with key size (time ratio to the smallest curve, and the exponent k in time ~ qbits^k):")
    names = list(r["primitives"])
    base = names[0]
    q0 = r["curves"][base]["qbits"]
    for op in ("pairing", "g1_mul", "gt_exp", "hash_g1"):
        out = []
        for c in names[1:]:
            ratio = r["primitives"][c][op] / r["primitives"][base][op]
            k = math.log(ratio) / math.log(r["curves"][c]["qbits"] / q0)
            out.append("%s: x%.1f (k=%.2f)" % (c, ratio, k))
        print("  %-8s %s" % (op, ", ".join(out)))

    print("\nEncrypting n bytes without a hybrid (one IBE ciphertext per 32-byte block):")
    for c, prim in r["primitives"].items():
        blocks = 2 ** 30 // 32  # 1 GiB
        enc = predict({"H1": 1, "P": 1}, prim) + blocks * predict({"M1": 1, "ET": 1}, prim)
        dec = blocks * predict({"P": 1, "M1": 1}, prim)
        print("  %-6s 1 GiB = %d blocks: encrypt ~%.1f h, decrypt ~%.1f h (hybrid: constant, ~%.0f ms)"
              % (c, blocks, enc / 3600, dec / 3600, predict(COUNTS["encrypt"], prim) * 1e3))


if __name__ == "__main__":
    main()
