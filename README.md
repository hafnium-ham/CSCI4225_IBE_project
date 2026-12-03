# Boneh-Franklin IBE vs RSA-OAEP and ElGamal: hybrid file-encryption benchmark

CSCI 4225 cryptography project. Implements Boneh-Franklin IBE (BasicIdent and FullIdent) on Charm, a streaming
AES-256-GCM file tool, RSA-OAEP and ElGamal baselines, and the benchmarks and report assets that compare them.

## Setup
Needs Python 3.13 (3.12 also worked), the PBC and GMP C libraries, and `charm-crypto-framework`, `cryptography`, `matplotlib`.
On macOS: `brew install gmp openssl@3 pbc python@3.13`, then in a virtual environment
`pip install charm-crypto-framework cryptography matplotlib`.
Check with: `python -c "from charm.toolbox.pairinggroup import PairingGroup; PairingGroup('SS512'); print('charm ok')"`

## Run
    make test                          # 47 unit tests
    make run-all / make rehearsal      # benchmark collection; does not regenerate the report
    make clean                         # remove caches and the rehearsal folder
    python3 run_all.py --rehearsal     # small end-to-end check (a few minutes), into results_rehearsal/
    python3 run_all.py                 # full run: 4..4096 MiB, 5 trials, three security levels, into results_full/
    python3 run_all.py --no-elgamal-3072 --resume   # skip the slow 3072-bit ElGamal prime / continue an interrupted run
    python3 run_all.py --skip-tests --resume        # resume benchmark steps using existing output files

The full run needs about 14 GiB of free disk space in the temporary folder for the 4096 MiB files.
On the development machine (Apple M3, 16 GiB) the benchmarks took about 23 minutes.

## Files
- `ibe_bf.py` Boneh-Franklin IBE (`BonehFranklinBasic`, `BonehFranklinIBE`); `filecrypt.py`, `stream_aead.py`,
  `rsa_baseline.py`, `elgamal_baseline.py` the file tool and baselines.
- `bench.py` file-size benchmark (checks every decrypted file against its source); `bench_ops.py` primitive costs and
  comparison with Charm's own implementation; `profile_charm.py`, `pure_ec.py`, `opcounts.py` profiling and operation counts.
- `make_report_assets.py`, `make_ops_tables.py`, `make_sections.py`, `plot_ops.py` are separate manual report-building utilities.
  `run_all.py` collects benchmark and profiling results without regenerating the report; `collect_platform.py` records the machine.
- `params/` two generated prime-order Type A pairing curves (about 112 and 128-bit security) used for the key-size comparison.
- `results_full/` the data and generated report pieces of the final run.
- `report/` the final LaTeX sources (`main.tex`, `appendix.tex`, `mybib.bib`) with the generated tables, text and figures;
  compile with pdflatex and bibtex, or upload the folder to Overleaf.

## Known limitations
One machine, five trials, no warm-up run. The 4096 MiB measurements are limited by disk and file-cache behaviour and are
noisy (see the report). Research code: not audited or hardened against side channels.
