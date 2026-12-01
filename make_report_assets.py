import argparse
import csv
from pathlib import Path
import matplotlib.pyplot as plt


def load_rows(csv_paths: list[str]) -> list[dict]:
    rows = []
    for raw in csv_paths:
        p = Path(raw)
        if not p.exists():
            continue
        with p.open(newline="", encoding="utf-8") as f:
            for r in csv.DictReader(f):
                rows.append({
                    "scheme": r["scheme"],
                    "size_mib": float(r["size_mib"]),
                    "keygen_setup_ms": float(r["keygen_setup_ms"]),
                    "enc_ms": float(r["enc_ms"]),
                    "enc_sd_ms": float(r["enc_sd_ms"]),
                    "enc_mib_s": float(r["enc_mib_s"]),
                    "dec_ms": float(r["dec_ms"]),
                    "dec_sd_ms": float(r["dec_sd_ms"]),
                    "dec_mib_s": float(r["dec_mib_s"]),
                    "overhead_bytes": int(float(r["overhead_bytes"])),
                })
    seen, unique = set(), []
    for r in rows:  # RSA/ElGamal appear in both CSVs; keep the first copy
        if (r["scheme"], r["size_mib"]) not in seen:
            seen.add((r["scheme"], r["size_mib"]))
            unique.append(r)
    return unique


def write_latex_table(rows: list[dict], out_path: Path, hardware: str | None = None, trials: int | None = None) -> None:
    hw = hardware if hardware else "\\todo{hardware}"
    n = trials if trials else "\\todo{trials}"
    head = ("Scheme & Size (MiB) & Enc Time (ms) & Enc (MiB/s) & Dec Time (ms) & Dec (MiB/s) & Overhead (B) \\\\")
    lines = [
        "% Auto-generated from benchmark CSVs (needs \\usepackage{longtable,booktabs})",
        "\\begingroup\\footnotesize\\setlength{\\tabcolsep}{3pt}",
        "\\begin{longtable}{llrrrrr}",
        f"\\caption{{File encryption and decryption benchmarks (mean $\\pm$ standard deviation over {n} trials; {hw}).}}",
        "\\label{tab:benchmarks}\\\\",
        "\\toprule", head, "\\midrule", "\\endfirsthead",
        "\\toprule", head, "\\midrule", "\\endhead",
        "\\bottomrule", "\\endfoot",
    ]
    for r in rows:
        size_str = f"{r['size_mib']:g}"
        name = r["scheme"].replace("_", "\\_")  # underscores must be escaped in LaTeX
        lines.append(
            f"{name} & {size_str} & "
            f"{r['enc_ms']:.2f} $\\pm$ {r['enc_sd_ms']:.2f} & {r['enc_mib_s']:.2f} & "
            f"{r['dec_ms']:.2f} $\\pm$ {r['dec_sd_ms']:.2f} & {r['dec_mib_s']:.2f} & "
            f"{r['overhead_bytes']:,} \\\\"
        )
    lines += ["\\end{longtable}", "\\endgroup"]
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def make_throughput_chart(rows: list[dict], out_path: Path) -> None:
    schemes = []
    for r in rows:
        if r["scheme"] not in schemes:
            schemes.append(r["scheme"])

    fig, (ax_enc, ax_dec) = plt.subplots(1, 2, figsize=(11.0, 4.4), sharex=True)
    for scheme in schemes:
        sub = sorted([r for r in rows if r["scheme"] == scheme], key=lambda x: x["size_mib"])
        xs = [r["size_mib"] for r in sub]
        ax_enc.plot(xs, [r["enc_mib_s"] for r in sub], marker="o", label=scheme)
        ax_dec.plot(xs, [r["dec_mib_s"] for r in sub], marker="s", label=scheme)

    for ax in (ax_enc, ax_dec):
        ax.set_xscale("log", base=2)
        ax.set_yscale("log")
    ax_enc.set_title("Encryption Throughput")
    ax_enc.set_ylabel("Throughput (MiB/s)")
    ax_enc.set_xlabel("Plaintext Size (MiB)")
    ax_enc.grid(True, linestyle="--", alpha=0.5)

    ax_dec.set_title("Decryption Throughput")
    ax_dec.set_xlabel("Plaintext Size (MiB)")
    ax_dec.grid(True, linestyle="--", alpha=0.5)
    ax_dec.legend(loc="best", fontsize=8.5)

    fig.tight_layout()
    fig.savefig(out_path, dpi=220)
    plt.close(fig)


def make_latency_overhead_chart(rows: list[dict], out_path: Path) -> None:
    schemes = []
    for r in rows:
        if r["scheme"] not in schemes:
            schemes.append(r["scheme"])

    fig, (ax_lat, ax_ovh) = plt.subplots(1, 2, figsize=(11.0, 4.4), sharex=True)
    for scheme in schemes:
        sub = sorted([r for r in rows if r["scheme"] == scheme], key=lambda x: x["size_mib"])
        xs = [r["size_mib"] for r in sub]
        ax_lat.plot(xs, [r["enc_ms"] for r in sub], marker="o", label=scheme)
        ax_ovh.plot(xs, [r["overhead_bytes"] / (1024 * 1024) for r in sub], marker="^", label=scheme)

    for ax in (ax_lat, ax_ovh):
        ax.set_xscale("log", base=2)
    ax_lat.set_yscale("log")
    ax_lat.set_title("Mean Encryption Time (Log Scale)")
    ax_lat.set_ylabel("Time (ms)")
    ax_lat.set_xlabel("Plaintext Size (MiB)")
    ax_lat.grid(True, linestyle="--", alpha=0.5)

    ax_ovh.set_yscale("log")
    ax_ovh.set_title("Ciphertext Overhead (Log Scale)")
    ax_ovh.set_ylabel("Overhead (MiB)")
    ax_ovh.set_xlabel("Plaintext Size (MiB)")
    ax_ovh.grid(True, linestyle="--", alpha=0.5)
    ax_ovh.legend(loc="best", fontsize=8.5)

    fig.tight_layout()
    fig.savefig(out_path, dpi=220)
    plt.close(fig)


LEVELS = {1024: 80, 2048: 112, 3072: 128}  # RSA / ElGamal modulus bits -> approximate security bits (NIST SP 800-57)
IBE_LEVELS = {"IBE-SS512": 80, "IBE-a_1024": 112, "IBE-a_1536": 128}  # Type A curves from params/ (see bench_ops.py)


def family_and_level(scheme: str):
    """('RSA', 112) for 'RSA-2048'; ('IBE', 80) for 'IBE-SS512'; level is None when unknown (e.g. IBE-BN254)."""
    if scheme.startswith("IBE-"):
        return "IBE", IBE_LEVELS.get(scheme)
    name, bits = scheme.rsplit("-", 1)
    return name, LEVELS.get(int(bits))


def make_keysize_chart(rows: list[dict], out_path: Path) -> None:
    """Time against key strength, one line per file size, one column per scheme family."""
    points = {}  # family -> size -> level -> (enc_ms, dec_ms)
    for r in rows:
        family, level = family_and_level(r["scheme"])
        if level is not None:
            points.setdefault(family, {}).setdefault(r["size_mib"], {})[level] = (r["enc_ms"], r["dec_ms"])
    families = [f for f in ("RSA", "ElGamal", "IBE") if f in points]
    if not families:
        return
    fig, axes = plt.subplots(2, len(families), figsize=(4.6 * len(families), 7.0), squeeze=False)
    for col, family in enumerate(families):
        for row, (idx, name) in enumerate(((0, "Encryption"), (1, "Decryption"))):
            ax = axes[row][col]
            for size in sorted(points[family]):
                levels = sorted(points[family][size])
                ax.plot(levels, [points[family][size][lv][idx] / 1000.0 for lv in levels], marker="o", label=f"{size:g}")
            ax.set_yscale("log")
            ax.set_xticks(sorted({lv for s in points[family].values() for lv in s}))
            ax.set_xlabel("Approximate security level (bits)")
            ax.set_ylabel(f"{name} time (s)")
            ax.set_title(f"{family}: {name.lower()}", fontsize=10)
            ax.grid(True, linestyle="--", alpha=0.5)
            ax.legend(title="File size (MiB)", fontsize=7)
    fig.tight_layout()
    fig.savefig(out_path, dpi=220)
    plt.close(fig)


def main() -> None:
    p = argparse.ArgumentParser(description="Make the report table and figures from benchmark CSV files.")
    p.add_argument("csvs", nargs="*", default=["r80.csv", "r112.csv", "r128.csv", "r_bn254.csv"],
                   help="CSV files written by bench.py (missing files are skipped)")
    p.add_argument("--hardware", help='for the table caption, e.g. "Apple M2 Pro, 16 GB, macOS 15"')
    p.add_argument("--trials", type=int, help="trials per measurement, for the table caption")
    a = p.parse_args()

    rows = load_rows(a.csvs)
    if not rows:
        raise SystemExit("No benchmark CSV files found.")
    fig_dir = Path("figures")
    fig_dir.mkdir(parents=True, exist_ok=True)
    write_latex_table(rows, Path("report_tables.tex"), a.hardware, a.trials)
    make_throughput_chart(rows, fig_dir / "throughput_panels.png")
    make_latency_overhead_chart(rows, fig_dir / "latency_overhead_panels.png")
    make_keysize_chart(rows, fig_dir / "keysize_panels.png")
    print("Generated report_tables.tex and figures/{throughput,latency_overhead,keysize}_panels.png")


if __name__ == "__main__":
    main()
