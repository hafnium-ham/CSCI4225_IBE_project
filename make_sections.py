"""Write the report text that depends on measurements, using only the files in the run folder:
  sec5_generated.tex, sec7_1_generated.tex, sec7_2_generated.tex, numbers.tex, appendix_commands.tex
Inputs: r80.csv r112.csv r128.csv (bench.py), ops_results.json (bench_ops.py), profile.json (profile_charm.py),
        platform.json (collect_platform.py), run_config.json (run_all.py).
Every number comes from those files. If anything needed is missing it stops with a message.
Run from inside the run folder:  python3 /path/to/make_sections.py"""
import json
import math
import sys
from pathlib import Path

from collect_platform import short
from make_report_assets import family_and_level, load_rows
from opcounts import COUNTS, predict

FAMILIES = [("RSA", "RSA-OAEP"), ("ElGamal", "ElGamal"), ("IBE", "IBE")]
NAME = dict(FAMILIES)
CSVS = ["r80.csv", "r112.csv", "r128.csv"]


def tex(s):
    """Escape text for LaTeX."""
    for a, b in (("\\", "\\textbackslash{}"), ("&", "\\&"), ("%", "\\%"), ("$", "\\$"), ("#", "\\#"),
                 ("_", "\\_"), ("{", "\\{"), ("}", "\\}"), ("~", "\\textasciitilde{}"), ("^", "\\textasciicircum{}")):
        s = s.replace(a, b)
    return s


def ver(value, label):
    """A version string for the text, or a TODO that blocks the final build if it could not be found."""
    return tex(value) if value and value != "unknown" else f"\\todo{{{label} version}}"


def num(x):
    return f"{x:,.0f}" if x >= 100 else f"{x:.1f}"


def size(s):
    return f"{s:g}"


def times(x):
    return f"{x:.2f}$\\times$"


def join_and(items):
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


def load_data(cfg):
    rows = load_rows(CSVS)
    data = {}
    for r in rows:
        fam, level = family_and_level(r["scheme"])
        if level is not None:
            data.setdefault((fam, level), {})[r["size_mib"]] = r
    want = sorted(float(x) for x in cfg["sizes"])
    problems = []
    for lvl in (80, 112, 128):
        for fam in ("RSA", "IBE") + (("ElGamal",) if lvl in cfg["elgamal_levels"] else ()):
            have = sorted(data.get((fam, lvl), {}))
            if have != want:
                problems.append(f"{fam} at {lvl} bits: expected sizes {want}, found {have}")
    if problems:
        sys.exit("Incomplete benchmark data:\n  " + "\n  ".join(problems))
    return data, want


def fams_at(data, level):
    return [f for f, _ in FAMILIES if (f, level) in data]


def levels_of(data, fam):
    return sorted(l for (f, l) in data if f == fam)


def get(data, fam, level, sz, field):
    row = data.get((fam, level), {}).get(sz)
    return row[field] if row else None


def table(label, caption, spec, header, rows):
    out = ["\\begin{table}[t]", "\\centering", "\\small", f"\\caption{{{caption}}}", f"\\label{{{label}}}",
           f"\\begin{{tabular}}{{{spec}}}", "\\toprule", " & ".join(header) + " \\\\", "\\midrule"]
    out += [" & ".join(r) + " \\\\" for r in rows]
    return "\n".join(out + ["\\bottomrule", "\\end{tabular}", "\\end{table}", ""])


# ---------------------------------------------------------------- Section 5
def section5(plat, cfg, sizes):
    hw = f"{tex(plat['cpu'])} ({plat['logical_cores']} logical core{'s' if str(plat['logical_cores']) != '1' else ''}, {plat['ram_gib']}~GiB RAM) running {tex(plat['os'])}"
    size_list = join_and([size(s) for s in sizes])
    awake = ("The machine was kept awake with \\texts{caffeinate}. " if cfg.get("caffeinate") else "")
    return f"""\\paragraph{{Platform.}}
All measurements were taken on one machine: {hw}. The software was Python {tex(plat['python'])}, Charm {ver(plat['charm_version'], 'Charm')} (which provides the PBC pairing code), and the \\texts{{cryptography}} package {ver(plat['cryptography_version'], 'cryptography')}.

\\paragraph{{What is timed.}}
For each scheme and key size, \\texts{{bench.py}} creates a file of random bytes, times the complete file-encryption call and the complete decryption call (reading the input and writing the output are included), and repeats this {cfg['trials']} time{'s' if cfg['trials'] != 1 else ''} for each of the file sizes {size_list}~MiB (1~MiB $=2^{{20}}$ bytes). We report the mean and standard deviation.
After timing, the decrypted file is compared byte for byte with the original, and the run stops with an error if they differ.
RSA and ElGamal key generation (including the safe-prime search) is done before timing starts and is not part of the file times.
The per-operation costs in Sections~\\ref{{sec:counts}} and~\\ref{{sec:charm}} are medians of {cfg.get('ops_trials', 100)} calls from \\texts{{bench\\_ops.py}}.

\\paragraph{{Limitations of the measurements.}}
There is no warm-up run, so the first trial includes cold caches. Files are read from and written to the operating system's file cache, which favours the fast schemes at small sizes. All runs are on a single machine, and times for the largest files include disk speed.
{awake}CPU frequency scaling, thermal throttling and background activity were not measured or controlled.
"""


# -------------------------------------------------------------- Section 7.1
def ratio_sentence(data, level, sizes):
    smin, smax = sizes[0], sizes[-1]
    parts = []
    for op, label in (("enc_ms", "encryption"), ("dec_ms", "decryption")):
        a = [get(data, "IBE", level, s, op) / get(data, "RSA", level, s, op) for s in (smin, smax)]
        parts.append(f"{label} {times(a[0])} at {size(smin)}~MiB and {times(a[1])} at {size(smax)}~MiB")
    return f"At the {level}-bit level IBE took, relative to RSA-OAEP, " + " and ".join(parts) + "."


def section71(data, sizes, trials=1, ram_gib=None):
    smin, smax = sizes[0], sizes[-1]
    levels = (80, 112, 128)
    out = []

    # table of times at the smallest and largest size
    rows = []
    for lvl in levels:
        for s in (smin, smax):
            cells = []
            for op in ("enc_ms", "dec_ms"):
                for fam, _ in FAMILIES:
                    v = get(data, fam, lvl, s, op)
                    cells.append(num(v) if v is not None else "--")
            rows.append([str(lvl), size(s)] + cells)
    out.append(table("tab:headline", f"Mean time in milliseconds to encrypt and decrypt the smallest and largest file at "
                     "each security level (R = RSA-OAEP, E = ElGamal, I = IBE).", "rrrrrrrr",
                     ["Level (bits)", "Size (MiB)", "Enc R", "Enc E", "Enc I", "Dec R", "Dec E", "Dec I"], rows))

    # throughput at the largest size
    sents = []
    for lvl in levels:
        fams = fams_at(data, lvl)
        names = join_and([NAME[f] for f in fams])
        enc = join_and([num(get(data, f, lvl, smax, "enc_mib_s")) for f in fams])
        dec = join_and([num(get(data, f, lvl, smax, "dec_mib_s")) for f in fams])
        sents.append(f"at {lvl} bits encryption ran at {enc}~MiB/s and decryption at {dec}~MiB/s for {names} respectively")
    out.append(f"At the largest file ({size(smax)}~MiB), " + "; ".join(sents) + ".\n")

    # smallest file: fixed per-file cost
    sents = []
    for lvl in levels:
        fams = fams_at(data, lvl)
        sents.append(f"{lvl} bits: " + join_and([f"{num(get(data, f, lvl, smin, 'enc_ms'))}~ms" for f in fams])
                     + " for " + join_and([NAME[f] for f in fams]))
    out.append(f"At the smallest file ({size(smin)}~MiB) the encryption times were " + "; ".join(sents)
               + ". The bulk cipher and file format are the same for all three schemes, so the differences at this size come from the "
               "public-key step (and measurement noise).\n")
    out.append(" ".join(ratio_sentence(data, lvl, sizes) for lvl in levels) + "\n")

    # growth with size
    s1, s2 = sizes[-2], sizes[-1]
    sents, all_slopes = [], []
    for op, label in (("enc_ms", "encryption"), ("dec_ms", "decryption")):
        per = []
        for fam, name in FAMILIES:
            slopes = [math.log(get(data, fam, l, s2, op) / get(data, fam, l, s1, op)) / math.log(s2 / s1)
                      for l in levels_of(data, fam)]
            all_slopes += slopes
            per.append(f"{name} {min(slopes):.2f} to {max(slopes):.2f}")
        sents.append(f"{label}: " + "; ".join(per))
    out.append(f"Between {size(s1)} and {size(s2)}~MiB the log-log slope of time against file size (1.0 would be exactly linear) was, "
               + " / ".join(sents) + ", over the key sizes measured.")
    if sorted(all_slopes)[len(all_slopes) // 2] > 1.15:
        ram = f" on a machine with {ram_gib}~GiB of RAM" if isinstance(ram_gib, (int, float)) else ""
        above = sum(1 for x in all_slopes if x > 1.0)
        out.append(f"Slopes above 1.0 mean that throughput fell between these two sizes; this happened for {above} of {len(all_slopes)} "
                   f"scheme, key-size and direction combinations. The plaintext, ciphertext and "
                   f"decrypted files of the largest size exist on disk at the same time ({3 * s2 / 1024:g}~GiB){ram}, so file-cache and disk "
                   "effects are a likely contributor; we did not test this.")
    out.append("")

    # spread between schemes and run-to-run variability at the largest size
    spreads = {}
    for op, label in (("enc_mib_s", "encryption"), ("dec_mib_s", "decryption")):
        for lvl in levels:
            v = [get(data, f, lvl, smax, op) for f in fams_at(data, lvl)]
            spreads[(label, lvl)] = (max(v) / min(v) - 1) * 100
    parts = [f"{label} " + ", ".join(f"{spreads[(label, l)]:.0f}\\% at {l} bits" for l in levels) for label in ("encryption", "decryption")]
    biggest = max(spreads.values())
    text = f"At {size(smax)}~MiB the fastest and slowest scheme differ in throughput by: " + "; ".join(parts) + "."
    noisy = False
    if trials > 1:
        cv = {}
        for op, sd, label in (("enc_ms", "enc_sd_ms", "encryption"), ("dec_ms", "dec_sd_ms", "decryption")):
            vals = [data[k][smax][sd] / data[k][smax][op] * 100 for k in data]
            cv[label] = (min(vals), max(vals))
        text += (f" The standard deviation over the {trials} trials was {cv['encryption'][0]:.0f}\\% to {cv['encryption'][1]:.0f}\\% "
                 f"of the mean for encryption and {cv['decryption'][0]:.0f}\\% to {cv['decryption'][1]:.0f}\\% for decryption.")
        noisy = biggest <= max(cv["encryption"][1], cv["decryption"][1])
    cause = ("the similar throughput of all three schemes is what one would expect if the shared AES-GCM streaming layer and disk I/O "
             "dominate at this size, but we did not time them separately.")
    if noisy:
        text += " Differences between schemes of this size are no larger than the run-to-run variation, so they cannot be interpreted; " + cause
    elif biggest <= 30:
        text += " This is what one would expect if the shared AES-GCM streaming layer and disk I/O dominate at this size; we did not time them separately."
    else:
        text += " We have not isolated the cause of the remaining difference between the schemes."
    out.append(text + "\n")

    # overhead
    sents, constant = [], True
    for fam, name in FAMILIES:
        vals = []
        for lvl in levels_of(data, fam):
            ov = {data[(fam, lvl)][s]["overhead_bytes"] for s in sizes}
            constant &= len(ov) == 1
            vals.append((lvl, min(ov)))
        sents.append(f"{name} " + ", ".join(f"{v}" for _, v in vals) + f"~bytes at {join_and([str(l) for l, _ in vals])} bits")
    out.append(("The ciphertext overhead did not depend on the file size for any scheme: " if constant else
                "The ciphertext overhead varied with the file size for at least one scheme; smallest values: ")
               + "; ".join(sents) + ". For IBE it grows with the size of the serialized group element $U$.\n")
    return "\n".join(out)


# -------------------------------------------------------------- Section 7.2
def section72(data, sizes):
    smin, smax = sizes[0], sizes[-1]
    levels = (80, 112, 128)
    rows, growth = [], {}
    for fam, name in FAMILIES:
        for op, label in (("enc_ms", "Enc"), ("dec_ms", "Dec")):
            for s in (smin, smax):
                cells = [num(get(data, fam, l, s, op)) if (fam, l) in data else "--" for l in levels]
                rows.append([name, label, size(s)] + cells)
                lv = levels_of(data, fam)
                growth[(fam, op, s)] = (lv[0], lv[-1], get(data, fam, lv[-1], s, op) / get(data, fam, lv[0], s, op))
    out = [table("tab:keysize", "Mean time in milliseconds against approximate security level for the smallest and largest file.",
                 "llrrrr", ["Scheme", "Op.", "Size (MiB)"] + [f"{l} bits" for l in levels], rows)]
    for op, label in (("enc_ms", "encryption"), ("dec_ms", "decryption")):
        parts = []
        for fam, name in FAMILIES:
            lo, hi, g_small = growth[(fam, op, smin)]
            g_large = growth[(fam, op, smax)][2]
            parts.append(f"{name} {g_small:.2f} at {size(smin)}~MiB and {g_large:.2f} at {size(smax)}~MiB (from {lo} to {hi} bits)")
        out.append(f"For {label}, the time changed with key size by a factor of: " + "; ".join(parts) + ".\n")
    mat = [(fam, growth[(fam, "enc_ms", smin)][2], growth[(fam, "enc_ms", smax)][2]) for fam, _ in FAMILIES]
    worst_small = max(mat, key=lambda t: t[1])
    worst_large = max(mat, key=lambda t: t[2])
    out.append(f"At {size(smin)}~MiB the largest growth in encryption time with key size was for {NAME[worst_small[0]]} "
               f"({times(worst_small[1])}); at {size(smax)}~MiB it was for {NAME[worst_large[0]]} ({times(worst_large[2])}).\n")
    out.append("The three security levels were measured in three separate runs, in the order 80, 112 and 128 bits, so differences between "
               "levels also include any change in the state of the machine between runs.\n")
    dec_large = [growth[(fam, "dec_ms", smax)][2] for fam, _ in FAMILIES]
    if all(g < 1 for g in dec_large):
        out.append(f"At {size(smax)}~MiB the decryption time was lower at the highest key size for every scheme (factors below 1). Because this "
                   "appears for all of them, it points to a difference between the runs (for example disk state) and not to the key size, "
                   "which affects each scheme differently; we did not test this.\n")
    shrink = [NAME[f] for f, a, b in mat if a > 1.5 * b]
    if shrink:
        out.append("For " + join_and(shrink) + " the key size mattered at least 1.5 times more for the smallest file than for the largest, "
                   "which is consistent with a key-size-dependent public-key step that is a fixed cost per file while the bulk cipher scales with the file size.\n")
    else:
        out.append("For no scheme did the key size matter at least 1.5 times more for the smallest file than for the largest.\n")
    out.append("The primitive costs behind these trends are in Table~\\ref{tab:growth}.\n")
    return "\n".join(out)


# --------------------------------------------------------------- conclusion
def conclusion_macros(data, sizes):
    """Sentences for the conclusion, written from the data so that no number is typed by hand."""
    smin, smax = sizes[0], sizes[-1]
    levels = (80, 112, 128)
    ratio = lambda a, b, l, sz, op: get(data, a, l, sz, op) / get(data, b, l, sz, op)
    m = {}

    ibe = join_and([f"{ratio('IBE', 'RSA', l, smin, 'enc_ms'):.1f}" for l in levels])
    elg_levels = [l for l in levels if ("ElGamal", l) in data]
    elg = join_and([f"{ratio('ElGamal', 'RSA', l, smin, 'enc_ms'):.1f}" for l in elg_levels])
    m["ConcSmallSentence"] = (f"For the smallest file ({size(smin)}~MiB), IBE encryption took {ibe} times as long as RSA-OAEP's at 80, 112 and 128 bits, "
                              f"and ElGamal's took {elg} times as long at {join_and([str(l) for l in elg_levels])} bits.")

    found = None
    for k, s0 in enumerate(sizes):
        dev = max(abs(ratio("IBE", "RSA", l, sz, op) - 1) for l in levels for sz in sizes[k:] for op in ("enc_ms", "dec_ms"))
        if dev <= 0.25:
            found = (s0, dev)
            break
    if found:
        m["ConcLargeSentence"] = (f"From {size(found[0])}~MiB upward, IBE's encryption and decryption times stayed within {found[1] * 100:.0f}\\% of "
                                  "RSA-OAEP's at all three levels, so for large files the fixed cost of the IBE operation is spread over the file.")
    else:
        m["ConcLargeSentence"] = "At no size did IBE's encryption and decryption times stay within 25\\% of RSA-OAEP's at all three levels."

    peak = []
    for op in ("enc_mib_s", "dec_mib_s"):
        for l in levels:
            v = [get(data, f, l, smax, op) for f in fams_at(data, l)]
            peak.append((max(v) / min(v) - 1) * 100)
    m["ConcSpreadSentence"] = (f"At the largest file ({size(smax)}~MiB) the fastest and slowest scheme differed in throughput by at most "
                               f"{max(peak):.0f}\\% at any level.")

    def growth(fam, op, sz):
        lv = levels_of(data, fam)
        return get(data, fam, lv[-1], sz, op) / get(data, fam, lv[0], sz, op)

    small = join_and([f"{growth(f, 'enc_ms', smin):.1f}" for f, _ in FAMILIES])
    dev = max(abs(growth(f, "enc_ms", smax) - 1) for f, _ in FAMILIES)
    m["ConcKeySentence"] = (f"From the lowest to the highest security level, the encryption time of the smallest file changed by factors of {small} "
                            f"for RSA-OAEP, ElGamal and IBE, while for the largest file the factors were within {dev * 100:.0f}\\% of 1, "
                            "so the key size had little visible effect on large files.")
    return m


# -------------------------------------------------------------- numbers.tex
def rng(lo, hi, fmt):
    a, b = fmt % lo, fmt % hi
    return a if a == b else f"{a} to {b}"


def numbers(data, sizes, ops, prof, plat):
    m = {}
    smin, smax = sizes[0], sizes[-1]
    m["SizeMin"], m["SizeMax"] = size(smin), size(smax)

    ov = lambda fam, lvl: data[(fam, lvl)][smin]["overhead_bytes"]
    if ("RSA", 112) in data:
        m["OvRSA"] = str(ov("RSA", 112))
    if ("ElGamal", 112) in data:
        m["OvElGamal"] = str(ov("ElGamal", 112))
    m["OvIBEList"] = join_and([str(ov("IBE", l)) for l in (80, 112, 128)])

    fams = fams_at(data, 112)
    enc = join_and([num(get(data, f, 112, smax, "enc_mib_s")) for f in fams])
    dec = join_and([num(get(data, f, 112, smax, "dec_mib_s")) for f in fams])
    m["AbstractResults"] = (f"At the largest file ({size(smax)}~MiB) and the 112-bit level, encryption ran at {enc}~MiB/s and "
                            f"decryption at {dec}~MiB/s for {join_and([NAME[f] for f in fams])} respectively.")

    # operation counts vs measurements
    curves = list(ops["primitives"])
    rel = [abs(predict(COUNTS[a], ops["primitives"][c]) - ops["charm"][c][a]["ours_s"]) / ops["charm"][c][a]["ours_s"]
           for c in curves for a in ("extract", "encrypt", "decrypt")]
    m["OpsAgree"] = f"{math.ceil(max(rel) * 100)}\\%"
    sf = [ops["charm"][c]["setup"]["ours_s"] / predict(COUNTS["setup"], ops["primitives"][c]) for c in curves]
    m["OpsSetupFactor"] = rng(min(sf), max(sf), "%.1f")
    base, q0 = curves[0], ops["curves"][curves[0]]["qbits"]
    k = lambda key: [math.log(ops["primitives"][c][key] / ops["primitives"][base][key]) / math.log(ops["curves"][c]["qbits"] / q0) for c in curves[1:]]
    m["OpsHashK"], m["OpsPairK"] = rng(min(k("hash_g1")), max(k("hash_g1")), "%.1f"), rng(min(k("pairing")), max(k("pairing")), "%.1f")
    blocks = 2 ** 30 // 32
    enc_h = [(predict({"H1": 1, "P": 1}, ops["primitives"][c]) + blocks * predict({"M1": 1, "ET": 1}, ops["primitives"][c])) / 3600 for c in curves]
    dec_h = [blocks * predict({"P": 1, "M1": 1}, ops["primitives"][c]) / 3600 for c in curves]
    m["OpsNHEnc"], m["OpsNHDec"] = rng(min(enc_h), max(enc_h), "%.0f"), rng(min(dec_h), max(dec_h), "%.0f")
    hy = [predict(COUNTS["encrypt"], ops["primitives"][c]) * 1e3 for c in curves]
    m["OpsHybridMs"] = rng(min(hy), max(hy), "%.0f")

    ratios = [(ops["charm"][c][a]["charm_s"] / ops["charm"][c][a]["ours_s"], a, c) for c in curves for a in ("setup", "extract", "encrypt", "decrypt")]
    lo, hi = min(r[0] for r in ratios), max(r[0] for r in ratios)
    far = max(ratios, key=lambda r: abs(r[0] - 1))
    m["CharmTableNote"] = (f"Across all algorithm and curve pairs, Charm's time divided by ours ranged from {lo:.2f} to {hi:.2f}; "
                           f"the largest deviation from 1 was {far[1]} on \\texts{{{tex(far[2])}}} ({far[0]:.2f}).")

    # profile
    pct = lambda x: ("under 1\\%" if x < 0.01 else f"{round(x * 100)}\\%")
    pe, po = prof["ours_encrypt"], prof["ours_decrypt"]
    m["ProfEncShareHash"], m["ProfEncSharePair"], m["ProfEncShareOwn"] = pct(pe["hash"]), pct(pe["pair"]), pct(pe["own"])
    m["ProfEncShareHelpers"], m["ProfDecSharePair"] = pct(pe["python_helpers"]), pct(po["pair"])
    for key, name in (("ours_encrypt", "ProfEncOurs"), ("charm_encrypt", "ProfEncCharm"), ("ours_decrypt", "ProfDecOurs"), ("charm_decrypt", "ProfDecCharm")):
        m[name] = f"{prof[key]['ms_per_call']:.2f}"
    d = lambda a, b: f"{abs(prof[a]['ms_per_call'] - prof[b]['ms_per_call']) / prof[b]['ms_per_call'] * 100:.0f}\\%"
    m["ProfEncDiff"], m["ProfDecDiff"] = d("charm_encrypt", "ours_encrypt"), d("charm_decrypt", "ours_decrypt")
    a_, j_, p_ = prof["ec_affine_ms"], prof["ec_jacobian_ms"], prof["ec_pbc_ms"]
    m["EcAffine"], m["EcJacobian"], m["EcPBC"] = f"{a_:.1f}", f"{j_:.1f}", f"{p_:.2f}"
    m["EcInvFactor"], m["EcCFactor"], m["EcTotalFactor"] = f"{a_ / j_:.1f}", f"{j_ / p_:.1f}", f"{a_ / p_:.0f}"
    m["EncPlain"], m["EncCached"], m["EncPP"] = f"{prof['enc_plain_ms']:.2f}", f"{prof['enc_cached_ms']:.2f}", f"{prof['enc_pp_ms']:.2f}"
    m["CacheFactor"] = f"{prof['enc_plain_ms'] / prof['enc_cached_ms']:.1f}"
    m["PPChange"] = f"{abs(prof['enc_cached_ms'] - prof['enc_pp_ms']) / prof['enc_cached_ms'] * 100:.0f}\\%"

    v = ver(plat["charm_version"], "Charm")
    chk = plat.get("charm_bf_decrypt_checks_membership")
    if chk is False:
        note = f"The Charm release we used (version {v}) does not check group membership of $U$ in its decryption, which is consistent with decryption costing the same."
    elif chk is True:
        note = (f"The Charm release we used (version {v}) additionally checks that $U$ lies in the group when decrypting; we measured that check "
                f"at {prof['ismember_ms']:.2f}~ms per call, and Charm's decryption took {prof['charm_decrypt']['ms_per_call'] - prof['ours_decrypt']['ms_per_call']:.2f}~ms "
                "more than ours per call under the profiler.")
    else:
        note = "We could not inspect the Charm source to see whether its decryption checks group membership."
    m["CharmDecryptNote"] = note
    m.update(conclusion_macros(data, sizes))
    return m


def commands_block(cfg, hardware):
    lines = []
    for cmd in cfg["commands"]:
        cmd = cmd.replace('--hardware "..."', f'--hardware "{hardware}"')
        words, cur, out = cmd.split(), "", []
        for w in words:
            if len(cur) + len(w) > 70 and cur:
                out.append(cur + " \\")
                cur = "    " + w
            else:
                cur = (cur + " " + w).strip() if cur else w
        out.append(cur)
        lines += out
    return "\\begin{verbatim}\n" + "\n".join(lines) + "\n\\end{verbatim}\n"


def main():
    for f in ("run_config.json", "platform.json", "ops_results.json", "profile.json"):
        if not Path(f).exists():
            sys.exit(f"Missing {f}: run python3 run_all.py first (this script must run inside the run folder).")
    cfg, plat = json.load(open("run_config.json")), json.load(open("platform.json"))
    ops, prof = json.load(open("ops_results.json")), json.load(open("profile.json"))
    cfg.setdefault("ops_trials", ops.get("trials", 100))
    data, sizes = load_data(cfg)

    Path("sec5_generated.tex").write_text(section5(plat, cfg, sizes))
    Path("sec7_1_generated.tex").write_text(section71(data, sizes, cfg["trials"], plat.get("ram_gib")))
    Path("sec7_2_generated.tex").write_text(section72(data, sizes))
    Path("appendix_commands.tex").write_text(commands_block(cfg, short(plat)))
    m = numbers(data, sizes, ops, prof, plat)
    Path("numbers.tex").write_text("% Auto-generated by make_sections.py. Do not edit by hand.\n"
                                   + "".join(f"\\renewcommand{{\\{k}}}{{{v}}}\n" for k, v in m.items()))
    print("wrote sec5_generated.tex sec7_1_generated.tex sec7_2_generated.tex appendix_commands.tex numbers.tex")


if __name__ == "__main__":
    main()
