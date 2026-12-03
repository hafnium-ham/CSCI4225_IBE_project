import argparse
import csv
import json
import os
import statistics
import tempfile
import time
from pathlib import Path

from charm.toolbox.integergroup import IntegerGroup
from charm.toolbox.pairinggroup import PairingGroup

from elgamal_baseline import elgamal_decrypt_file, elgamal_encrypt_file, elgamal_keygen, elgamal_paramgen
from ibe_bf import BonehFranklinIBE
from rsa_baseline import rsa_decrypt_file, rsa_encrypt_file, rsa_keygen

CACHE_PATH = Path.home() / ".cache" / "csci4225_elgamal_groups.json"


def _load_elgamal_cache() -> dict:
    if not CACHE_PATH.exists():
        return {}
    try:
        return json.loads(CACHE_PATH.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _save_elgamal_cache(cache: dict) -> None:
    CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
    CACHE_PATH.write_text(json.dumps(cache, indent=2), encoding="utf-8")


def _get_cached_elgamal_group(bits: int):
    res = elgamal_paramgen(bits)
    if isinstance(res, tuple):
        group, g = res
    else:
        group = res
        g = getattr(group, "g", None) or group.randomGen()
        group.g = g
    return group, g


def _keygen_elgamal_cached(bits: int):
    group, g = _get_cached_elgamal_group(bits)
    t0 = time.perf_counter()
    try:
        pub, priv = elgamal_keygen(bits, group=group, g=g)
    except TypeError:
        pub, priv = elgamal_keygen(bits)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    if "group" not in pub:
        pub["group"] = group
    if "group" not in priv:
        priv["group"] = group
    if "g" not in pub:
        pub["g"] = g
    if "g" not in priv:
        priv["g"] = g
    return pub, priv, elapsed_ms


def _setup_ibe(curve: str, identity: str = "alice@nmsu.edu"):
    group = PairingGroup(curve)
    ibe = BonehFranklinIBE(group)
    t0 = time.perf_counter()

    if hasattr(ibe, "setup"):
        setup_res = ibe.setup()
    elif hasattr(ibe, "keygen_master"):
        setup_res = ibe.keygen_master()
    else:
        raise RuntimeError("BonehFranklinIBE missing setup/keygen_master method")

    if isinstance(setup_res, tuple) and len(setup_res) == 2:
        params, master_key = setup_res
    else:
        params = setup_res
        master_key = getattr(ibe, "msk", getattr(ibe, "master_key", params))

    if hasattr(ibe, "extract"):
        user_key = ibe.extract(master_key, identity)
    elif hasattr(ibe, "keygen"):
        user_key = ibe.keygen(master_key, identity)
    else:
        raise RuntimeError("BonehFranklinIBE missing extract/keygen method")

    setup_ms = (time.perf_counter() - t0) * 1000.0
    return ibe, params, user_key, identity, setup_ms


def _encrypt_ibe_file(ibe, params, identity: str, src_path: Path, enc_path: Path) -> None:
    if hasattr(ibe, "encrypt_file"):
        ibe.encrypt_file(params, identity, str(src_path), str(enc_path))
    elif hasattr(ibe, "encrypt"):
        ct = ibe.encrypt(params, identity, src_path.read_bytes())
        enc_path.write_bytes(ct if isinstance(ct, (bytes, bytearray)) else str(ct).encode("utf-8"))
    else:
        raise RuntimeError("BonehFranklinIBE missing encrypt_file/encrypt method")


def _decrypt_ibe_file(ibe, params, user_key, identity: str, enc_path: Path, dec_path: Path) -> None:
    if hasattr(ibe, "decrypt_file"):
        ibe.decrypt_file(params, user_key, str(enc_path), str(dec_path))
    elif hasattr(ibe, "decrypt"):
        pt = ibe.decrypt(params, user_key, enc_path.read_bytes())
        dec_path.write_bytes(pt if isinstance(pt, (bytes, bytearray)) else str(pt).encode("utf-8"))
    else:
        raise RuntimeError("BonehFranklinIBE missing decrypt_file/decrypt method")


def _measure_trials(fn, trials: int) -> tuple[float, float]:
    times_ms = []
    for _ in range(trials):
        t0 = time.perf_counter()
        fn()
        times_ms.append((time.perf_counter() - t0) * 1000.0)
    return statistics.mean(times_ms), statistics.stdev(times_ms) if len(times_ms) > 1 else 0.0


def _create_sample_file(path: Path, size_bytes: int) -> None:
    chunk_size = 1024 * 1024
    remaining = size_bytes
    with open(path, "wb") as f:
        while remaining > 0:
            n = min(chunk_size, remaining)
            f.write(os.urandom(n))
            remaining -= n


def run_benchmarks(sizes_mib: list[float], trials: int, curve: str, work_dir: Path) -> list[dict]:
    rows = []

    # 1. RSA-2048
    t0 = time.perf_counter()
    rsa_pub, rsa_priv = rsa_keygen(2048)
    rsa_keygen_ms = (time.perf_counter() - t0) * 1000.0

    for mib in sizes_mib:
        size_bytes = int(mib * 1024 * 1024)
        src = work_dir / f"rsa_{mib}mib.bin"
        enc = work_dir / f"rsa_{mib}mib.enc"
        dec = work_dir / f"rsa_{mib}mib.dec"
        _create_sample_file(src, size_bytes)

        enc_mean, enc_sd = _measure_trials(lambda: rsa_encrypt_file(rsa_pub, str(src), str(enc)), trials)
        dec_mean, dec_sd = _measure_trials(lambda: rsa_decrypt_file(rsa_priv, str(enc), str(dec)), trials)
        overhead_bytes = enc.stat().st_size - size_bytes

        enc_mbps = mib / (enc_mean / 1000.0) if enc_mean > 0 else 0.0
        dec_mbps = mib / (dec_mean / 1000.0) if dec_mean > 0 else 0.0
        row = {
            "scheme": "RSA-2048",
            "size_mib": mib,
            "keygen_setup_ms": round(rsa_keygen_ms, 3),
            "enc_ms": round(enc_mean, 3),
            "enc_sd_ms": round(enc_sd, 3),
            "enc_mib_s": round(enc_mbps, 2),
            "dec_ms": round(dec_mean, 3),
            "dec_sd_ms": round(dec_sd, 3),
            "dec_mib_s": round(dec_mbps, 2),
            "overhead_bytes": overhead_bytes,
            "kem_exp_ops": 2,
        }
        rows.append(row)
        print(f"[RSA-2048]     {mib:5.1f} MiB | Enc: {enc_mean:8.2f} ms ({enc_mbps:7.1f} MiB/s) | Dec: {dec_mean:8.2f} ms ({dec_mbps:7.1f} MiB/s)")

    # 2. ElGamal-2048
    elg_pub, elg_priv, elg_keygen_ms = _keygen_elgamal_cached(2048)

    for mib in sizes_mib:
        size_bytes = int(mib * 1024 * 1024)
        src = work_dir / f"elg_{mib}mib.bin"
        enc = work_dir / f"elg_{mib}mib.enc"
        dec = work_dir / f"elg_{mib}mib.dec"
        _create_sample_file(src, size_bytes)

        enc_mean, enc_sd = _measure_trials(lambda: elgamal_encrypt_file(elg_pub, str(src), str(enc)), trials)
        dec_mean, dec_sd = _measure_trials(lambda: elgamal_decrypt_file(elg_priv, str(enc), str(dec)), trials)
        overhead_bytes = enc.stat().st_size - size_bytes

        enc_mbps = mib / (enc_mean / 1000.0) if enc_mean > 0 else 0.0
        dec_mbps = mib / (dec_mean / 1000.0) if dec_mean > 0 else 0.0
        row = {
            "scheme": "ElGamal-2048",
            "size_mib": mib,
            "keygen_setup_ms": round(elg_keygen_ms, 3),
            "enc_ms": round(enc_mean, 3),
            "enc_sd_ms": round(enc_sd, 3),
            "enc_mib_s": round(enc_mbps, 2),
            "dec_ms": round(dec_mean, 3),
            "dec_sd_ms": round(dec_sd, 3),
            "dec_mib_s": round(dec_mbps, 2),
            "overhead_bytes": overhead_bytes,
            "kem_exp_ops": 3,
        }
        rows.append(row)
        print(f"[ElGamal-2048] {mib:5.1f} MiB | Enc: {enc_mean:8.2f} ms ({enc_mbps:7.1f} MiB/s) | Dec: {dec_mean:8.2f} ms ({dec_mbps:7.1f} MiB/s)")

    # 3. Boneh-Franklin IBE
    ibe, params, user_key, identity, ibe_setup_ms = _setup_ibe(curve)
    label = f"IBE-{curve}"

    for mib in sizes_mib:
        size_bytes = int(mib * 1024 * 1024)
        src = work_dir / f"ibe_{mib}mib.bin"
        enc = work_dir / f"ibe_{mib}mib.enc"
        dec = work_dir / f"ibe_{mib}mib.dec"
        _create_sample_file(src, size_bytes)

        enc_mean, enc_sd = _measure_trials(lambda: _encrypt_ibe_file(ibe, params, identity, src, enc), trials)
        dec_mean, dec_sd = _measure_trials(lambda: _decrypt_ibe_file(ibe, params, user_key, identity, enc, dec), trials)
        overhead_bytes = enc.stat().st_size - size_bytes

        enc_mbps = mib / (enc_mean / 1000.0) if enc_mean > 0 else 0.0
        dec_mbps = mib / (dec_mean / 1000.0) if dec_mean > 0 else 0.0
        row = {
            "scheme": label,
            "size_mib": mib,
            "keygen_setup_ms": round(ibe_setup_ms, 3),
            "enc_ms": round(enc_mean, 3),
            "enc_sd_ms": round(enc_sd, 3),
            "enc_mib_s": round(enc_mbps, 2),
            "dec_ms": round(dec_mean, 3),
            "dec_sd_ms": round(dec_sd, 3),
            "dec_mib_s": round(dec_mbps, 2),
            "overhead_bytes": overhead_bytes,
            "kem_exp_ops": 2,
        }
        rows.append(row)
        print(f"[{label:12s}] {mib:5.1f} MiB | Enc: {enc_mean:8.2f} ms ({enc_mbps:7.1f} MiB/s) | Dec: {dec_mean:8.2f} ms ({dec_mbps:7.1f} MiB/s)")

    return rows


def write_csv(rows: list[dict], out_path: Path) -> None:
    if not rows:
        return
    with open(out_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)


def main() -> None:
    parser = argparse.ArgumentParser(description="Benchmark RSA, ElGamal, and Boneh-Franklin IBE file encryption.")
    parser.add_argument("--quick", action="store_true", help="Run fast preset (1, 10, 50 MiB, 2 trials)")
    parser.add_argument("--sizes", type=str, default="1,10,50", help="Comma-separated file sizes in MiB")
    parser.add_argument("--trials", type=int, default=3, help="Number of timing trials per size")
    parser.add_argument("--curve", type=str, default="SS512", help="Charm PairingGroup curve name (e.g., SS512, BN254)")
    parser.add_argument("--out-csv", type=str, default="bench_results.csv", help="Output CSV filename")
    args = parser.parse_args()

    if args.quick:
        sizes_mib = [1.0, 10.0, 50.0]
        trials = 2
    else:
        sizes_mib = [float(x.strip()) for x in args.sizes.split(",") if x.strip()]
        trials = args.trials

    print(f"\n=== File-Size Benchmark (RSA-2048 vs ElGamal-2048 vs IBE-{args.curve}) ===")
    with tempfile.TemporaryDirectory(prefix="csci4225_bench_") as tmp:
        rows = run_benchmarks(sizes_mib, trials=trials, curve=args.curve, work_dir=Path(tmp))

    out_csv = Path(args.out_csv)
    write_csv(rows, out_csv)
    print(f"\nSaved benchmark results to {out_csv.resolve()}")


if __name__ == "__main__":
    main()