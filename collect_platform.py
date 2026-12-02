"""Record the machine and software versions for the report.
Run: python3 collect_platform.py [--out platform.json] [--short]
--short prints a one-line hardware description (used for table captions)."""
import argparse
import importlib.metadata as md
import json
import platform
import subprocess
import sys
from datetime import date


def run(*cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, check=True).stdout.strip()
    except Exception:
        return ""


def hardware():
    """CPU model, logical cores and RAM in GiB. macOS uses sysctl; Linux reads /proc."""
    cpu, cores, ram = "", "", ""
    if sys.platform == "darwin":
        cpu = run("sysctl", "-n", "machdep.cpu.brand_string")
        cores = run("sysctl", "-n", "hw.ncpu")
        mem = run("sysctl", "-n", "hw.memsize")
        ram = round(int(mem) / 2**30) if mem.isdigit() else ""
    else:
        try:
            for line in open("/proc/cpuinfo"):
                if line.startswith("model name"):
                    cpu = line.split(":", 1)[1].strip()
                    break
            for line in open("/proc/meminfo"):
                if line.startswith("MemTotal"):
                    ram = round(int(line.split()[1]) / 2**20)
                    break
            cores = str(len([1 for line in open("/proc/cpuinfo") if line.startswith("processor")]))
        except OSError:
            pass
    return {"cpu": cpu or "unknown CPU", "logical_cores": cores or "?", "ram_gib": ram or "?"}


def operating_system():
    if sys.platform == "darwin":
        return "macOS " + (run("sw_vers", "-productVersion") or platform.mac_ver()[0])
    return f"{platform.system()} {platform.release()}"


def version(pkg):
    try:
        return md.version(pkg) or "unknown"
    except md.PackageNotFoundError:
        return "unknown"


def charm_decrypt_checks_membership():
    """Does the installed Charm's IBE_BonehFranklin.decrypt call ismember? (differs between releases)"""
    try:
        import inspect
        from charm.schemes.ibenc import ibenc_bf01
        return "ismember" in inspect.getsource(ibenc_bf01)
    except Exception:
        return None


def collect():
    hw = hardware()
    return {
        **hw,
        "os": operating_system(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "charm_version": version("charm-crypto-framework"),
        "cryptography_version": version("cryptography"),
        "matplotlib_version": version("matplotlib"),
        "charm_bf_decrypt_checks_membership": charm_decrypt_checks_membership(),
        "date": date.today().isoformat(),
    }


def short(info):
    return f"{info['cpu']}, {info['logical_cores']} logical cores, {info['ram_gib']} GiB RAM, {info['os']}"


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--out", default="platform.json")
    p.add_argument("--short", action="store_true")
    a = p.parse_args()
    info = collect()
    if a.short:
        print(short(info))
    else:
        with open(a.out, "w") as f:
            json.dump(info, f, indent=2)
        print(json.dumps(info, indent=2))
