import argparse
import csv
import filecmp
import os
import sys
import statistics
import tempfile
import time
from pathlib import Path

from charm.toolbox.pairinggroup import PairingGroup

from elgamal_baseline import elgamal_decrypt_file, elgamal_encrypt_file, elgamal_keygen
from filecrypt import decrypt_file, encrypt_file
from ibe_bf import BonehFranklinIBE
from rsa_baseline import rsa_decrypt_file, rsa_encrypt_file, rsa_keygen

IDENTITY = "alice@nmsu.edu"
MIB = 1024 * 1024


_KEEP_ALIVE = []  # Charm segfaults if a group is freed while elements made from it still exist


def load_group(curve: str):
    """A Charm curve name (SS512, BN254) or a path to a PBC .param file."""
    group = PairingGroup(curve, param_file=True) if curve.endswith(".param") else PairingGroup(curve)
    _KEEP_ALIVE.append(group)
    return group


def create_sample_file(path: Path, size_bytes: int) -> None:
    with open(path, "wb") as f:
        remaining = size_bytes
        while remaining > 0:
            n = min(MIB, remaining)
            f.write(os.urandom(n))
            remaining -= n


def measure(fn, trials: int) -> tuple[float, float]:
    """Mean and standard deviation of fn() in milliseconds."""
    times = []
    for _ in range(trials):
        start = time.perf_counter()
        fn()
        times.append((time.perf_counter() - start) * 1000.0)
    return statistics.mean(times), (statistics.stdev(times) if len(times) > 1 else 0.0)


def bench_scheme(label, setup_ms, enc_fn, dec_fn, mib, trials, work_dir):
    """Times enc_fn(src, enc) and dec_fn(enc, dec) on a fresh random file, one result row.
    Fails loudly if the decrypted file differs from the original."""
    size_bytes = int(mib * MIB)
    src, enc, dec = (work_dir / n for n in ("src.bin", "enc.bin", "dec.bin"))
    create_sample_file(src, size_bytes)
    enc_ms, enc_sd = measure(lambda: enc_fn(str(src), str(enc)), trials)
    dec_ms, dec_sd = measure(lambda: dec_fn(str(enc), str(dec)), trials)
    if not filecmp.cmp(src, dec, shallow=False):
        raise RuntimeError(f"{label}: decrypted file differs from the original at {mib} MiB")
    overhead = enc.stat().st_size - size_bytes
    for p in (src, enc, dec):
        p.unlink()
    row = {
        "scheme": label,
        "size_mib": mib,
        "keygen_setup_ms": round(setup_ms, 3),
        "enc_ms": round(enc_ms, 3),
        "enc_sd_ms": round(enc_sd, 3),
        "enc_mib_s": round(mib / (enc_ms / 1000.0), 2),
        "dec_ms": round(dec_ms, 3),
        "dec_sd_ms": round(dec_sd, 3),
        "dec_mib_s": round(mib / (dec_ms / 1000.0), 2),
        "overhead_bytes": overhead,
    }
    print(f"[{label:14s}] {mib:7.1f} MiB | Enc {enc_ms:9.2f} ms ({row['enc_mib_s']:8.1f} MiB/s)"
          f" | Dec {dec_ms:9.2f} ms ({row['dec_mib_s']:8.1f} MiB/s) | +{overhead} B", flush=True)
    return row


def make_schemes(schemes, curve, rsa_bits, elg_bits):
    """Returns [(label, setup_ms, enc_fn, dec_fn)]. All keys are made before any timing starts.
    Each function binds its own keys as default arguments: closures over the shared names `pub`/`priv`
    would all see the last scheme's keys."""
    out = []
    if "rsa" in schemes:
        t0 = time.perf_counter()
        pub, priv = rsa_keygen(rsa_bits)
        ms = (time.perf_counter() - t0) * 1000.0
        out.append((f"RSA-{rsa_bits}", ms,
                    lambda i, o, k=pub: rsa_encrypt_file(k, i, o),
                    lambda i, o, k=priv: rsa_decrypt_file(k, i, o)))
    if "elgamal" in schemes:
        t0 = time.perf_counter()
        pub, priv = elgamal_keygen(elg_bits)  # includes the one-off safe-prime search
        ms = (time.perf_counter() - t0) * 1000.0
        out.append((f"ElGamal-{elg_bits}", ms,
                    lambda i, o, k=pub: elgamal_encrypt_file(k, i, o),
                    lambda i, o, k=priv: elgamal_decrypt_file(k, i, o)))
    if "ibe" in schemes:
        group = load_group(curve)
        ibe = BonehFranklinIBE(group)
        t0 = time.perf_counter()
        pk, mk = ibe.setup()
        sk = ibe.extract(mk, IDENTITY)
        ms = (time.perf_counter() - t0) * 1000.0
        label = "IBE-" + Path(curve).stem if curve.endswith(".param") else f"IBE-{curve}"
        out.append((label, ms,
                    lambda i, o, a=(ibe, pk): encrypt_file(a[0], a[1], IDENTITY, i, o),
                    lambda i, o, a=(ibe, pk, sk): decrypt_file(a[0], a[1], a[2], i, o)))
    return out


def run_benchmarks(sizes_mib, trials, schemes, curve, rsa_bits, elg_bits, work_dir):
    made = make_schemes(schemes, curve, rsa_bits, elg_bits)
    rows = []
    for mib in sizes_mib:
        for label, setup_ms, enc_fn, dec_fn in made:
            rows.append(bench_scheme(label, setup_ms, enc_fn, dec_fn, mib, trials, work_dir))
    return rows


def write_csv(rows, out_path: Path) -> None:
    rows = sorted(rows, key=lambda r: (r["scheme"], r["size_mib"]))
    with open(out_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)


def main() -> None:
    p = argparse.ArgumentParser(description="Benchmark RSA, ElGamal and Boneh-Franklin IBE file encryption.")
    p.add_argument("--quick", action="store_true", help="1, 10, 50 MiB with 2 trials")
    p.add_argument("--sizes", default="4,16,64,256,1024", help="comma-separated file sizes in MiB")
    p.add_argument("--trials", type=int, default=3)
    p.add_argument("--schemes", default="rsa,elgamal,ibe", help="any of rsa,elgamal,ibe")
    p.add_argument("--curve", default="SS512", help="SS512, BN254, or a path such as params/a_1024.param")
    p.add_argument("--rsa-bits", type=int, default=2048)
    p.add_argument("--elgamal-bits", type=int, default=2048)
    p.add_argument("--out-csv", default="bench_results.csv")
    a = p.parse_args()

    sizes, trials = ([1.0, 10.0, 50.0], 2) if a.quick else ([float(x) for x in a.sizes.split(",")], a.trials)
    with tempfile.TemporaryDirectory(prefix="ibe_bench_") as tmp:
        rows = run_benchmarks(sizes, trials, a.schemes.split(","), a.curve, a.rsa_bits, a.elgamal_bits, Path(tmp))
    write_csv(rows, Path(a.out_csv))
    print(f"\nSaved {a.out_csv}")


if __name__ == "__main__":
    main()
    sys.stdout.flush()
    os._exit(0)  # skip interpreter teardown: Charm can segfault while freeing pairing groups (seen on macOS)
