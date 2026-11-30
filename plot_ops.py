"""Figures for the primitive costs and the Charm comparison, from ops_results.json
(run `python3 bench_ops.py` first). Output: figures/primitives.png, figures/charm_comparison.png.
The file-size figures come from make_report_assets.py."""
import json
import os

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

OPS = ["setup", "extract", "encrypt", "decrypt"]


def save(fig, name):
    os.makedirs("figures", exist_ok=True)
    fig.tight_layout()
    fig.savefig("figures/" + name, dpi=150)
    plt.close(fig)


def key_label(r, scheme, key):
    if scheme == "ibe":
        c = r["curves"][key]
        return "%s (q=%d bits, ~%d-bit security)" % (key, c["qbits"], c["security"])
    return "%s-bit key" % key


def plot_primitives(r):
    curves = list(r["primitives"])
    ops = ["pairing", "g1_mul", "gt_exp", "hash_g1"]
    names = ["pairing", "G1 scalar mult", "GT exponentiation", "hash to G1"]
    fig, ax = plt.subplots(figsize=(7, 4))
    width = 0.8 / len(curves)
    for i, c in enumerate(curves):
        ys = [r["primitives"][c][op] * 1e3 for op in ops]
        xs = [j + i * width for j in range(len(ops))]
        ax.bar(xs, ys, width, label=key_label(r, "ibe", c))
    ax.set_xticks([j + width * (len(curves) - 1) / 2 for j in range(len(ops))])
    ax.set_xticklabels(names)
    ax.set_yscale("log")
    ax.set_xlabel("Operation")
    ax.set_ylabel("Time per operation (ms, log scale)")
    ax.set_title("Cost of the operations Boneh-Franklin is built from")
    ax.legend(fontsize=8)
    save(fig, "primitives.png")


def plot_charm(r):
    curves = list(r["charm"])
    fig, axes = plt.subplots(1, len(curves), figsize=(4.5 * len(curves), 4), squeeze=False)
    for ax, c in zip(axes[0], curves):
        xs = range(len(OPS))
        ax.bar([x - 0.2 for x in xs], [r["charm"][c][op]["ours_s"] * 1e3 for op in OPS], 0.4, label="Ours")
        ax.bar([x + 0.2 for x in xs], [r["charm"][c][op]["charm_s"] * 1e3 for op in OPS], 0.4, label="Charm IBE_BonehFranklin")
        ax.set_xticks(list(xs))
        ax.set_xticklabels(OPS)
        ax.set_xlabel("IBE algorithm")
        ax.set_ylabel("Time per call (ms)")
        ax.set_title(key_label(r, "ibe", c), fontsize=9)
        ax.legend(fontsize=8)
    save(fig, "charm_comparison.png")


def main():
    r = json.load(open("ops_results.json"))
    plot_primitives(r)
    plot_charm(r)


if __name__ == "__main__":
    main()
