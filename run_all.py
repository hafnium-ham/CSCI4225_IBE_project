#!/usr/bin/env python3
"""Collect benchmark and profiling results.

  python3 run_all.py               full benchmark run into results_full/
  python3 run_all.py --rehearsal   small benchmark run into results_rehearsal/

Options: --sizes 4,16,...  --trials N  --outdir DIR  --skip-tests
         --no-elgamal-3072  --resume

Existing report files are not regenerated or modified.
The report-building scripts remain available as separate manual utilities.
"""
import argparse
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from collect_platform import collect, short

HERE = Path(__file__).resolve().parent
PY = sys.executable
LEVELS = [  # (csv name, curve name for bench.py, curve as shown in the appendix, RSA/ElGamal bits)
    ("r80.csv", "SS512", "SS512", 1024),
    ("r112.csv", str(HERE / "params" / "a_1024.param"), "params/a_1024.param", 2048),
    ("r128.csv", str(HERE / "params" / "a_1536.param"), "params/a_1536.param", 3072),
]


class Runner:
    def __init__(self, outdir, total, resume=False):
        self.outdir, self.total, self.k, self.resume = outdir, total, 0, resume
        self.log = open(outdir / "run_all.log", "a", buffering=1)
        self.awake = ["caffeinate", "-i"] if shutil.which("caffeinate") else []

    def say(self, text):
        print(text, flush=True)
        self.log.write(text + "\n")

    def step(self, title, cmd, cwd=None, tee=None, keep_awake=False, skip_if=None):
        self.k += 1
        self.say(f"\n[{self.k}/{self.total}] {title}")
        if skip_if is not None and self.resume and (self.outdir / skip_if).exists():
            self.say(f"    skipped: {skip_if} already exists (--resume)")
            return
        start = time.time()
        full = (self.awake if keep_awake else []) + [str(c) for c in cmd]
        proc = subprocess.Popen(full, cwd=cwd or self.outdir, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        captured = []
        for line in proc.stdout:
            captured.append(line)
            print("    " + line, end="", flush=True)
            self.log.write("    " + line)
        code = proc.wait()
        if tee:
            (self.outdir / tee).write_text("".join(captured))
        if code != 0:
            self.say(f"\nFAILED (exit code {code}) in step: {title}\nSee {self.outdir / 'run_all.log'}")
            sys.exit(1)
        self.say(f"    done in {time.time() - start:.0f} s")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--rehearsal", action="store_true")
    p.add_argument("--sizes", default=None, help="MiB, comma separated")
    p.add_argument("--trials", type=int, default=None)
    p.add_argument("--outdir", default=None)
    p.add_argument("--skip-tests", action="store_true")
    p.add_argument("--resume", action="store_true", help="skip steps whose output files already exist")
    p.add_argument("--no-elgamal-3072", action="store_true", help="skip ElGamal at 3072 bits (its safe-prime search can be very slow)")
    a = p.parse_args()

    sizes = a.sizes or ("4,16" if a.rehearsal else "4,16,64,256,1024,4096")
    trials = a.trials or (1 if a.rehearsal else 5)
    no_elg3072 = a.no_elgamal_3072 or a.rehearsal
    outdir = Path(a.outdir or ("results_rehearsal" if a.rehearsal else "results_full")).resolve()
    outdir.mkdir(parents=True, exist_ok=True)
    size_list = [float(x) for x in sizes.split(",")]
    if len(size_list) < 2:
        sys.exit("Need at least two file sizes.")

    # preflight
    need_gib = 3 * max(size_list) / 1024 + 2
    free_gib = shutil.disk_usage(tempfile.gettempdir()).free / 2 ** 30
    if free_gib < need_gib:
        sys.exit(f"Not enough free disk space in {tempfile.gettempdir()}: need about {need_gib:.0f} GiB, have {free_gib:.0f} GiB.")
    try:
        import charm.toolbox.pairinggroup  # noqa: F401
        import cryptography  # noqa: F401
    except ImportError as e:
        sys.exit(f"Missing dependency ({e}). Activate the environment that has charm-crypto-framework and cryptography.")

    info = collect()
    hardware = short(info)
    total = (0 if a.skip_tests else 1) + 1 + len(LEVELS) + 3
    r = Runner(outdir, total, a.resume)
    r.say(f"Output folder: {outdir}\nSizes (MiB): {sizes}   trials: {trials}   free disk in tmp: {free_gib:.0f} GiB\nMachine: {hardware}")
    if not a.rehearsal:
        r.say("The full run can take a long time; the 3072-bit ElGamal safe-prime search is the least predictable part "
              "(use --no-elgamal-3072 to skip it).")

    if not a.skip_tests:
        r.step("unit tests (python3 run_tests.py)", [PY, "run_tests.py"], cwd=HERE)
    r.step("record platform", [PY, HERE / "collect_platform.py", "--out", "platform.json"])

    for csv_name, curve, _curve_shown, bits in LEVELS:
        schemes = "rsa,ibe" if (bits == 3072 and no_elg3072) else "rsa,elgamal,ibe"
        args = ["--sizes", sizes, "--trials", str(trials), "--schemes", schemes, "--rsa-bits", str(bits)]
        if "elgamal" in schemes:
            args += ["--elgamal-bits", str(bits)]
        args += ["--curve", curve, "--out-csv", csv_name]
        r.step(f"file benchmark, {bits}-bit RSA/ElGamal vs {Path(curve).stem} -> {csv_name}",
               [PY, "-W", "ignore", HERE / "bench.py"] + args, keep_awake=True, skip_if=csv_name)

    r.step("operation costs and Charm comparison (bench_ops.py)", [PY, "-W", "ignore", HERE / "bench_ops.py"], keep_awake=True, skip_if="ops_results.json")
    r.step("operation-count printout", [PY, HERE / "opcounts.py"], tee="opcounts.txt")
    r.step("profile of ours vs Charm (profile_charm.py)", [PY, "-W", "ignore", HERE / "profile_charm.py"], tee="profile.txt", keep_awake=True, skip_if="profile.json")

    r.say("\nBenchmark collection finished. Existing report files were left unchanged.")
    if a.rehearsal:
        r.say("This was a rehearsal: its numbers are NOT final results.")



if __name__ == "__main__":
    main()
