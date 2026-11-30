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


def write_latex_table(rows: list[dict], out_path: Path) -> None:
    lines = [
        "% Auto-generated from benchmark CSVs",
        "\\begin{table*}[t]",
        "\\centering",
        "\\caption{File Encryption and Decryption Benchmarks Across 5 Trials (WSL2, Intel Core i7-10870H).}",
        "\\label{tab:benchmarks}",
        "\\resizebox{\\linewidth}{!}{%",
        "\\begin{tabular}{llrrrrr}",
        "\\toprule",
        "Scheme & Size (MiB) & Enc Time (ms) & Enc (MiB/s) & Dec Time (ms) & Dec (MiB/s) & Overhead (B) \\\\",
        "\\midrule",
    ]
    for r in rows:
        size_str = f"{r['size_mib']:.1f}"
        lines.append(
            f"{r['scheme']} & {size_str} & "
            f"{r['enc_ms']:.2f} $\\pm$ {r['enc_sd_ms']:.2f} & {r['enc_mib_s']:.2f} & "
            f"{r['dec_ms']:.2f} $\\pm$ {r['dec_sd_ms']:.2f} & {r['dec_mib_s']:.2f} & "
            f"{r['overhead_bytes']:,} \\\\"
        )
    lines.extend([
        "\\bottomrule",
        "\\end{tabular}%",
        "}",
        "\\end{table*}",
    ])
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


def main() -> None:
    rows = load_rows(["bench_results.csv", "bench_bn254.csv"])
    if not rows:
        raise SystemExit("No benchmark CSV files found.")
    fig_dir = Path("figures")
    fig_dir.mkdir(parents=True, exist_ok=True)
    write_latex_table(rows, Path("report_tables.tex"))
    make_throughput_chart(rows, fig_dir / "throughput_panels.png")
    make_latency_overhead_chart(rows, fig_dir / "latency_overhead_panels.png")
    print("Generated report_tables.tex, figures/throughput_panels.png, and figures/latency_overhead_panels.png")


if __name__ == "__main__":
    main()