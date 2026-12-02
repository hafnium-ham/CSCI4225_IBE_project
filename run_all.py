#!/usr/bin/env python3
"""Run the whole project end to end and prepare every generated piece of the report.

  python3 run_all.py               full run: sizes 4..4096 MiB, 5 trials, into results_full/
  python3 run_all.py --rehearsal   small run (4 and 16 MiB, 1 trial) into results_rehearsal/, to check the pipeline first

Options: --sizes 4,16,...  --trials N  --outdir DIR  --skip-tests  --no-elgamal-3072  --resume
--resume skips every step whose output file already exists in the output folder (use it to continue an interrupted run).
Steps: tests, platform info, file benchmarks at 3 security levels, operation costs, profile, figures and tables,
generated report text. It stops at the first failure and says which step failed."""
import argparse
import json
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile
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
        import matplotlib  # noqa: F401
    except ImportError as e:
        sys.exit(f"Missing dependency ({e}). Activate the environment that has charm-crypto-framework, cryptography and matplotlib.")

    info = collect()
    hardware = short(info)
    total = (0 if a.skip_tests else 1) + 1 + len(LEVELS) + 4 + 1 + 1 + 1
    r = Runner(outdir, total, a.resume)
    started = time.strftime("%Y-%m-%d %H:%M:%S")
    r.say(f"Output folder: {outdir}\nSizes (MiB): {sizes}   trials: {trials}   free disk in tmp: {free_gib:.0f} GiB\nMachine: {hardware}")
    if not a.rehearsal:
        r.say("The full run can take a long time; the 3072-bit ElGamal safe-prime search is the least predictable part "
              "(use --no-elgamal-3072 to skip it).")

    commands = []
    if not a.skip_tests:
        r.step("unit tests (python3 run_tests.py)", [PY, "run_tests.py"], cwd=HERE)
    r.step("record platform", [PY, HERE / "collect_platform.py", "--out", "platform.json"])

    for csv_name, curve, curve_shown, bits in LEVELS:
        schemes = "rsa,ibe" if (bits == 3072 and no_elg3072) else "rsa,elgamal,ibe"
        args = ["--sizes", sizes, "--trials", str(trials), "--schemes", schemes, "--rsa-bits", str(bits)]
        if "elgamal" in schemes:
            args += ["--elgamal-bits", str(bits)]
        args += ["--curve", curve, "--out-csv", csv_name]
        r.step(f"file benchmark, {bits}-bit RSA/ElGamal vs {Path(curve).stem} -> {csv_name}",
               [PY, "-W", "ignore", HERE / "bench.py"] + args, keep_awake=True, skip_if=csv_name)
        shown = ["python3", "bench.py"] + [curve_shown if x == curve else x for x in args]
        commands.append(" ".join(shown))

    r.step("operation costs and Charm comparison (bench_ops.py)", [PY, "-W", "ignore", HERE / "bench_ops.py"], keep_awake=True, skip_if="ops_results.json")
    commands.append("python3 bench_ops.py")
    r.step("figures for operation costs", [PY, HERE / "plot_ops.py"])
    r.step("operation-count printout", [PY, HERE / "opcounts.py"], tee="opcounts.txt")
    r.step("operation tables", [PY, HERE / "make_ops_tables.py"])
    r.step("profile of ours vs Charm (profile_charm.py)", [PY, "-W", "ignore", HERE / "profile_charm.py"], tee="profile.txt", keep_awake=True, skip_if="profile.json")
    commands.append("python3 profile_charm.py")

    csvs = [c[0] for c in LEVELS]
    r.step("results table and figures", [PY, HERE / "make_report_assets.py", *csvs, "--hardware", hardware, "--trials", str(trials)])
    commands.append(f'python3 make_report_assets.py {" ".join(csvs)} --hardware "..." --trials {trials}')
    commands.append("python3 make_ops_tables.py")

    cfg = {"sizes": size_list, "trials": trials, "commands": commands, "caffeinate": bool(r.awake),
           "elgamal_levels": [80, 112] if no_elg3072 else [80, 112, 128], "started": started,
           "finished": time.strftime("%Y-%m-%d %H:%M:%S"), "rehearsal": a.rehearsal}
    (outdir / "run_config.json").write_text(json.dumps(cfg, indent=2))
    r.step("generate report text (Sections 5, 7.1, 7.2 and all quoted numbers)", [PY, HERE / "make_sections.py"])

    bundle = outdir / "overleaf_upload.zip"
    names = ["report_tables.tex", "sec5_generated.tex", "sec7_1_generated.tex", "sec7_2_generated.tex", "numbers.tex",
             "appendix_commands.tex"] + sorted(p.name for p in outdir.glob("tab_*.tex"))
    with zipfile.ZipFile(bundle, "w", zipfile.ZIP_DEFLATED) as z:
        for n in names:
            z.write(outdir / n, n)
        for fig in sorted((outdir / "figures").glob("*.png")):
            z.write(fig, "figures/" + fig.name)

    r.say(f"\nAll steps finished.\nUpload {bundle} contents to Overleaf next to main.tex, appendix.tex and mybib.bib.")
    if a.rehearsal:
        r.say("This was a rehearsal: its numbers are NOT results. Run without --rehearsal for the real data.")


if __name__ == "__main__":
    main()
