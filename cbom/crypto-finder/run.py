#!/usr/bin/env python3
"""Install SCANOSS crypto-finder + OpenGrep + open-crypto-rules and run CBOM experiments on Vanetza.

Writes results/<experiment>/{findings.json,cbom.json}, results/findings.csv and results/comparison.md.

Location: <vanetza>/cbom/crypto-finder/run.py
Usage:    ./run.py [all|setup|experiments] [--api-key KEY]        (default: all)
Rules:    default = open-crypto-rules, offline (no API key needed).
          With an API key (--api-key, or the SCANOSS_API_KEY variable) the remote SCANOSS ruleset is used
          instead and results go to results-remote/.
Env vars: INSTALL_DEPS=1        apt-install missing tools (needs sudo)
          ONLY=E1-baseline,E3-include-tests   run a subset of the experiments
          REBUILD=1             rebuild crypto-finder   NO_COLOR=1   plain output
          CRYPTO_FINDER_REF / RULES_REF   git branch, tag or commit to use (default: the default branch)
"""
import argparse
import atexit
import csv
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path

# ----------------------------------------------------------------------------- arguments
parser = argparse.ArgumentParser(add_help=False)
parser.add_argument("command", nargs="?", default="all", choices=["all", "setup", "experiments"])
parser.add_argument("--api-key", "--API-KEY", dest="api_key", default=os.environ.get("SCANOSS_API_KEY", ""))
parser.add_argument("-h", "--help", action="store_true")
ARGS = parser.parse_args()
if ARGS.help:
    sys.exit(__doc__)
API_KEY = ARGS.api_key.strip()
REMOTE = bool(API_KEY)

# ----------------------------------------------------------------------------- settings
HERE = Path(__file__).resolve().parent
VANETZA_ROOT = Path(os.environ.get("VANETZA_ROOT", HERE.parent.parent))
WORK_DIR = Path(os.environ.get("WORK_DIR", HERE / "work"))
RESULTS_DIR = Path(os.environ.get("RESULTS_DIR", HERE / ("results-remote" if REMOTE else "results")))
LOG_DIR = WORK_DIR / "logs"
BIN_DIR = WORK_DIR / "bin"
INPUT_DIR = WORK_DIR / "input"  # copy of the scanned sources, same layout as in the Vanetza repo

FINDER_REPO = "https://github.com/scanoss/crypto-finder.git"
FINDER_DIR = WORK_DIR / "crypto-finder"
FINDER_BIN = FINDER_DIR / "target" / "crypto-finder"  # where `make build` puts it
RULES_REPO = "https://github.com/scanoss/open-crypto-rules.git"
RULES_DIR = WORK_DIR / "open-crypto-rules"
RULES_PATH = RULES_DIR / "semgrep-rules"
OPENGREP_VERSION = "1.22.0"  # the version crypto-finder recommends
OPENGREP_BIN = BIN_DIR / "opengrep"
MIN_GO = (1, 21)  # older Go cannot download the newer toolchain that crypto-finder needs

# Same scope as the sonar-cryptography runs.
SCAN_SOURCES = ["vanetza/security", "tools/certify", "tools/socktap"]
SCAN_TIMEOUT = "30m"
COMMON_FLAGS = ["--no-dedup"]  # in every experiment: keep every match instead of one per line


@dataclass
class Experiment:
    name: str
    flags: list  # extra `crypto-finder scan` flags
    description: str


# OpenGrep has no preprocessor: it reads every #if branch, even #if 0 (tested), so there are no "defines" experiments.
EXPERIMENTS = [
    Experiment("E1-baseline", [],
               "Default settings plus --no-dedup (like every experiment). The reference result."),
    Experiment("E2-no-default-exclusions", ["--no-default-exclusions"],
               "Turn off the built-in folder exclusions (vendor, build output, generated code ...). Do they hide findings?"),
    Experiment("E3-include-tests", ["--include-tests"],
               "Also scan test sources, skipped by default (tests/ folders, test_*.cpp, *_test.cpp ...). Do they add findings?"),
]
if os.environ.get("ONLY"):
    wanted = os.environ["ONLY"].split(",")
    unknown = [w for w in wanted if w not in [e.name for e in EXPERIMENTS]]
    if unknown:
        sys.exit(f"ONLY: unknown experiment(s): {', '.join(unknown)}")
    EXPERIMENTS = [e for e in EXPERIMENTS if e.name in wanted]

# ----------------------------------------------------------------------------- output helpers
TTY = sys.stdout.isatty()
COLOR = TTY and not os.environ.get("NO_COLOR")
UTF8 = (sys.stdout.encoding or "").lower().startswith("utf")
OK, BAD, WARN, DOT, RULE = ("✔", "✘", "▲", "•", "━") if UTF8 else ("+", "x", "!", "*", "=")
FULL, EMPTY = ("█", "░") if UTF8 else ("#", "-")
SPINNER = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏" if UTF8 else "|/-\\"
WIDTH = shutil.get_terminal_size().columns


def style(code, text):
    return f"\033[{code}m{text}\033[0m" if COLOR else text


bold = lambda t: style("1", t)
dim = lambda t: style("2", t)
green = lambda t: style("32", t)
yellow = lambda t: style("33", t)
red = lambda t: style("31", t)
cyan = lambda t: style("36", t)


def bar(done, total, width=28):
    filled = min(width, done * width // max(total, 1))
    return FULL * filled + EMPTY * (width - filled)


def duration(seconds):
    seconds = int(seconds)
    return f"{seconds // 60}m{seconds % 60:02d}s" if seconds >= 60 else f"{seconds}s"


class Fail(Exception):
    """A step failed; the message is shown to the user and the run stops."""


class Steps:
    """Numbered step headers with an overall progress bar."""

    def __init__(self, total):
        self.total, self.current = total, 0

    def start(self, title):
        percent = self.current * 100 // self.total
        print(f"\n{cyan(RULE * 2)} {bold(f'[{self.current + 1}/{self.total}] {title}')}")
        print(f"   {dim('overall')} {bar(self.current, self.total)} {dim(f'{percent}%')}")
        self.current += 1


def ok(text):
    print(f"   {green(OK)} {text}")


def info(text):
    print(f"   {dim(DOT + ' ' + text)}")


def warn(text):
    print(f"   {yellow(WARN)} {yellow(text)}", file=sys.stderr)


if TTY:  # always bring the cursor back
    atexit.register(lambda: print("\033[?25h", end=""))


def spinner_line(label, started, status=""):
    frame = SPINNER[int((time.time() - started) * 10) % len(SPINNER)]
    room = max(10, WIDTH - len(label) - 18)
    print(f"\r\033[K   {cyan(frame)} {label}  {dim(duration(time.time() - started))}  {dim(status[:room])}", end="", flush=True)


# ----------------------------------------------------------------------------- running commands
def last_line(log):
    """Status text: the last non-empty line of a log file."""
    text = log.read_text(errors="replace").replace("\r", "\n")
    text = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", text)
    lines = [l.strip() for l in text.splitlines() if l.strip()]
    return lines[-1] if lines else ""


log_count = 0


def run_task(label, cmd, cwd=None, env=None, status=last_line, must_succeed=True):
    """Run a command with a spinner. Its output goes to a log file. Returns (ok, log_path)."""
    global log_count
    log_count += 1
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    log = LOG_DIR / f"{log_count:02d}-{re.sub(r'[^A-Za-z0-9]+', '_', label)}.log"
    started = time.time()
    if TTY:
        print("\033[?25l", end="")
    else:
        info(f"{label} ...")
    with open(log, "wb") as out:
        try:
            proc = subprocess.Popen(cmd, cwd=cwd, env=env, stdout=out, stderr=subprocess.STDOUT)
        except FileNotFoundError:
            raise Fail(f"{label}: command not found: {cmd[0]}")
        try:
            while proc.poll() is None:
                if TTY:
                    spinner_line(label, started, status(log))
                time.sleep(0.1)
        except BaseException:
            proc.terminate()
            raise
    if TTY:
        print("\r\033[K\033[?25h", end="")
    elapsed = duration(time.time() - started)
    if proc.returncode == 0:
        ok(f"{label}  {dim('(' + elapsed + ')')}")
        return True, log
    print(f"   {red(BAD)} {label}  {dim('(failed after ' + elapsed + ')')}", file=sys.stderr)
    for line in log.read_text(errors="replace").splitlines()[-12:]:
        print(f"       | {line}", file=sys.stderr)
    print(f"     full log: {log}", file=sys.stderr)
    if must_succeed:
        raise Fail(f"{label} failed")
    return False, log


def output_of(cmd, cwd=None):
    """Run a short command and return its output (stdout + stderr), or '?' if it cannot run."""
    try:
        done = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    except OSError:
        return "?"
    return (done.stdout + done.stderr).strip() or "?"


def tool_env():
    """Environment for crypto-finder: OpenGrep on PATH, and the API key (only in the child process)."""
    env = {**os.environ, "PATH": f"{BIN_DIR}{os.pathsep}{os.environ['PATH']}"}
    if REMOTE:
        env["SCANOSS_API_KEY"] = API_KEY
    return env


# ----------------------------------------------------------------------------- setup steps
def check_prerequisites():
    install = os.environ.get("INSTALL_DEPS") == "1"
    tools = {"git": "git", "make": "make", "go": "golang-go"}
    packages = [pkg for cmd, pkg in tools.items() if not shutil.which(cmd)]

    if packages and install:
        subprocess.run(["sudo", "-v"], check=True)  # ask for the sudo password up front
        run_task("Updating package lists", ["sudo", "-n", "apt-get", "update"])
        run_task("Installing " + " ".join(packages),
                 ["sudo", "-n", "env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y", *packages])
    elif packages:
        warn("missing: " + " ".join(packages) + "  (INSTALL_DEPS=1 installs them with apt)")

    problems = [c for c in tools if not shutil.which(c)]
    if problems:
        raise Fail(f"missing: {', '.join(problems)}  (run with INSTALL_DEPS=1)")

    found = re.search(r"go(\d+)\.(\d+)", output_of(["go", "version"]))
    if not found or (int(found.group(1)), int(found.group(2))) < MIN_GO:
        raise Fail(f"Go {MIN_GO[0]}.{MIN_GO[1]}+ is required, found: {output_of(['go', 'version'])}")
    if platform.machine() not in ("x86_64", "aarch64", "arm64"):
        raise Fail(f"unsupported CPU: {platform.machine()}")
    for folder in SCAN_SOURCES:
        if not (VANETZA_ROOT / folder).is_dir():
            raise Fail(f"{VANETZA_ROOT / folder} not found; is {VANETZA_ROOT} the Vanetza source tree?")
    ok(f"git, make, {output_of(['go', 'version']).split()[2]}")


def clone(label, repo, folder, ref):
    """Clone a repository (once) and optionally check out a branch, tag or commit."""
    if not (folder / ".git").is_dir():
        run_task(f"Cloning {label}", ["git", "clone", "--progress", repo, str(folder)])
    if ref:
        run_task(f"Checking out {ref}", ["git", "-C", str(folder), "checkout", "-q", ref])
    head = output_of(["git", "log", "-1", "--format=%h  %s"], cwd=folder)
    ok(f"{label} at {head[:70]}")


def prepare_rules():
    WORK_DIR.mkdir(parents=True, exist_ok=True)
    clone("open-crypto-rules", RULES_REPO, RULES_DIR, os.environ.get("RULES_REF"))
    if not RULES_PATH.is_dir():
        raise Fail(f"{RULES_PATH} not found; the repository layout changed")
    rules = len(list(RULES_PATH.rglob("rules.yaml")))
    ok(f"{rules} rule files ({', '.join(sorted(p.name for p in RULES_PATH.iterdir() if p.is_dir()))})")


def build_finder():
    clone("crypto-finder", FINDER_REPO, FINDER_DIR, os.environ.get("CRYPTO_FINDER_REF"))
    if FINDER_BIN.exists() and os.environ.get("REBUILD") != "1":
        ok(f"already built {dim('(REBUILD=1 to force)')}")
    else:
        info("the first build downloads the Go toolchain and modules (needs proxy.golang.org)")
        run_task("Building crypto-finder (make build)", ["make", "build"], cwd=FINDER_DIR)
    if not FINDER_BIN.exists():
        raise Fail(f"{FINDER_BIN} was not produced; see the logs in {LOG_DIR}")
    ok(f"crypto-finder: {output_of([str(FINDER_BIN), 'version']).splitlines()[0][:60]}")


def download(url, destination):
    """Download a file with a progress bar."""
    def show(blocks, block_size, total):
        if TTY and total > 0:
            done = min(blocks * block_size, total)
            print(f"\r\033[K   {cyan(DOT)} Downloading  {bar(done, total, 20)} {done * 100 // total}%", end="", flush=True)
    urllib.request.urlretrieve(url, destination, show)
    if TTY:
        print("\r\033[K", end="")


def install_opengrep():
    if OPENGREP_BIN.exists() and OPENGREP_VERSION in output_of([str(OPENGREP_BIN), "--version"]):
        ok(f"OpenGrep {OPENGREP_VERSION} already installed")
        return
    asset = {"x86_64": "opengrep_manylinux_x86", "aarch64": "opengrep_manylinux_aarch64",
             "arm64": "opengrep_manylinux_aarch64"}[platform.machine()]
    url = f"https://github.com/opengrep/opengrep/releases/download/v{OPENGREP_VERSION}/{asset}"
    BIN_DIR.mkdir(parents=True, exist_ok=True)
    download(url, OPENGREP_BIN)
    OPENGREP_BIN.chmod(0o755)
    ok(f"downloaded {asset}  {dim('sha256 ' + hashlib.sha256(OPENGREP_BIN.read_bytes()).hexdigest()[:16] + '...')}")
    version = output_of([str(OPENGREP_BIN), "--version"])
    if OPENGREP_VERSION not in version:
        raise Fail(f"OpenGrep reports '{version}', expected {OPENGREP_VERSION}")
    ok(f"installed to {dim(str(OPENGREP_BIN))}")


# ----------------------------------------------------------------------------- experiments
def stage_sources():
    """Copy the scanned folders to work/input, keeping their paths relative to the Vanetza root."""
    shutil.rmtree(INPUT_DIR, ignore_errors=True)
    for folder in SCAN_SOURCES:
        shutil.copytree(VANETZA_ROOT / folder, INPUT_DIR / folder)
    files = [p for p in INPUT_DIR.rglob("*") if p.suffix in (".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx")]
    ok(f"{len(files)} C/C++ files staged from {', '.join(SCAN_SOURCES)}")


def scan_flags():
    if REMOTE:
        return []  # the API key reaches crypto-finder through SCANOSS_API_KEY; the remote ruleset is the default
    return ["--no-remote-rules", "--rules-dir", str(RULES_PATH)]


def short_rule(rule):
    """Rule ids repeat their folder path; keep the part after the language ('openssl.algorithm....low-level')."""
    return rule.split(".c.", 1)[1] if ".c." in rule else rule


def read_findings(path):
    """Raw findings as [(rule, file, line, match), ...] from the interim JSON."""
    found = []
    for finding in json.loads(path.read_text()).get("findings") or []:
        file = finding.get("file_path", "?").replace(f"{INPUT_DIR}/", "")
        for asset in finding.get("cryptographic_assets") or []:
            rules = asset.get("rules") or [{}]
            found.append((rules[0].get("id", "?"), file, asset.get("start_line", 0), (asset.get("match") or "").strip()))
    return sorted(found)


def read_cbom(path):
    """CBOM summary: (component names, evidence occurrences) from the CycloneDX file."""
    components = json.loads(path.read_text()).get("components") or []
    occurrences = sum(len(c.get("evidence", {}).get("occurrences", [])) for c in components)
    return [c.get("name", "?") for c in components], occurrences


def run_experiment(experiment):
    folder = RESULTS_DIR / experiment.name
    shutil.rmtree(folder, ignore_errors=True)
    folder.mkdir(parents=True)
    info("rules:  " + ("remote SCANOSS ruleset" if REMOTE else f"open-crypto-rules (offline), {RULES_PATH}"))
    info("flags:  " + " ".join(COMMON_FLAGS + experiment.flags))

    findings_json, cbom_json = folder / "findings.json", folder / "cbom.json"
    started = time.time()
    scan = [str(FINDER_BIN), "scan", *scan_flags(), *COMMON_FLAGS, *experiment.flags, "--timeout", SCAN_TIMEOUT,
            "--format", "json", "--output", str(findings_json), str(INPUT_DIR)]
    succeeded, log = run_task("Scanning", scan, env=tool_env(), must_succeed=False)
    shutil.copy(log, folder / "scan.log")
    if succeeded:
        succeeded, log = run_task("Converting to CycloneDX CBOM",
                                  [str(FINDER_BIN), "convert", str(findings_json), "--output", str(cbom_json)],
                                  env=tool_env(), must_succeed=False)
        shutil.copy(log, folder / "convert.log")

    result = {"name": experiment.name, "seconds": time.time() - started, "description": experiment.description,
              "findings": [], "components": [], "occurrences": 0}
    if not succeeded or not findings_json.exists():
        result.update(state="failed", note=f"see results/{experiment.name}/scan.log and convert.log")
        return result

    result["findings"] = read_findings(findings_json)
    if cbom_json.exists():
        result["components"], result["occurrences"] = read_cbom(cbom_json)
    result["state"] = "ok" if result["findings"] else "empty"
    result["note"] = ", ".join(sorted({short_rule(rule) for rule, *_ in result["findings"]}))
    count = f"{len(result['findings'])} finding(s)"
    ok(f"{bold(count)}, CBOM: {len(result['components'])} component(s), {result['occurrences']} evidence location(s)")
    if not result["findings"]:
        warn("no cryptographic assets detected")
    for rule, file, line, match in result["findings"]:
        print(f"       {short_rule(rule):<48} {file}:{line}  {dim(match[:40])}")
    return result


def run_experiments(steps):
    steps.start("Preparing scan session")
    for path in (FINDER_BIN, OPENGREP_BIN):
        if not path.exists():
            raise Fail(f"{path} not found; run: ./run.py setup")
    if not REMOTE and not RULES_PATH.is_dir():
        raise Fail("open-crypto-rules not found; run: ./run.py setup")
    ok("remote SCANOSS ruleset (API key given)" if REMOTE else "open-crypto-rules, offline (no API key)")
    stage_sources()
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    write_versions()

    results = []
    for experiment in EXPERIMENTS:
        steps.start(f"Experiment {bold(experiment.name)} {dim(experiment.description)}")
        results.append(run_experiment(experiment))
    return results


def write_versions():
    """Record what was run, so the results can be reproduced."""
    lines = [
        f"date:           {time.strftime('%Y-%m-%d %H:%M:%S %z')}",
        f"vanetza:        {output_of(['git', 'rev-parse', 'HEAD'], cwd=VANETZA_ROOT)}",
        f"crypto-finder:  {output_of([str(FINDER_BIN), 'version']).replace(chr(10), ' | ')}",
        f"  commit:       {output_of(['git', 'rev-parse', 'HEAD'], cwd=FINDER_DIR)}",
        f"opengrep:       {output_of([str(OPENGREP_BIN), '--version'])}",
        f"  sha256:       {hashlib.sha256(OPENGREP_BIN.read_bytes()).hexdigest()}",
        f"go:             {output_of(['go', 'version'])}",
        "rules:          " + ("remote SCANOSS ruleset" if REMOTE else
                              f"open-crypto-rules {output_of(['git', 'rev-parse', 'HEAD'], cwd=RULES_DIR)}"),
        f"scope:          {', '.join(SCAN_SOURCES)}",
    ]
    (RESULTS_DIR / "versions.txt").write_text("\n".join(lines) + "\n")


# ----------------------------------------------------------------------------- summary and main
def evidence_matrix(results):
    """Which finding appeared in which experiment.

    Returns (experiment ids, rows), rows = [((rule, file, line, match), {ids that found it}), ...].
    """
    finished = [r for r in results if r["state"] in ("ok", "empty")]
    ids = [r["name"].split("-")[0] for r in finished]
    found = {}
    for r, short in zip(finished, ids):
        for key in r["findings"]:
            found.setdefault(key, set()).add(short)
    return ids, sorted(found.items(), key=lambda item: (item[0][1], item[0][2], item[0][0]))


def write_reports(results):
    """findings.csv (one row per finding) and comparison.md (experiments side by side)."""
    with open(RESULTS_DIR / "findings.csv", "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["experiment", "rule", "file", "line", "match"])
        for r in results:
            for rule, file, line, match in r["findings"]:
                writer.writerow([r["name"], rule, file, line, match])

    ids, rows = evidence_matrix(results)
    lines = ["# Experiments", "", "| id | experiment | findings | CBOM components | CBOM evidence | question |",
             "|---|---|---|---|---|---|"]
    for r in results:
        lines.append(f"| {r['name'].split('-')[0]} | {r['name']} | {len(r['findings'])} | {len(r['components'])} | "
                     f"{r['occurrences']} | {r['description']} |")
    lines += ["", "# Findings per experiment", "",
              "| rule | location | match | " + " | ".join(ids) + " |",
              "|---|---|---|" + "---|" * len(ids)]
    for (rule, file, line, match), found_in in rows:
        lines.append(f"| {rule} | {file}:{line} | `{match[:50]}` | " + " | ".join("yes" if i in found_in else "-" for i in ids) + " |")
    (RESULTS_DIR / "comparison.md").write_text("\n".join(lines) + "\n")


def print_summary(results, started):
    print(f"\n{cyan(RULE * 2)} {bold('Summary')}")
    print(f"   {dim('overall')} {bar(1, 1)} {dim('100%')}")
    if results:
        width = max(len(r["name"]) for r in results) + 2
        header = f"{'experiment':<{width}}{'findings':<10}{'components':<12}{'evidence':<10}{'time':<8}rules"
        print(f"\n   {dim('  ' + header)}")
        for r in results:
            icon, paint = {"ok": (OK, green), "empty": (WARN, yellow)}.get(r["state"], (BAD, red))
            note = r["note"][: max(10, WIDTH - width - 50)]
            print(f"   {paint(icon)} {r['name']:<{width}}{len(r['findings']):<10}{len(r['components']):<12}"
                  f"{r['occurrences']:<10}{duration(r['seconds']):<8}{dim(note)}")

        ids, rows = evidence_matrix(results)
        if rows:
            print(f"\n   {bold('Findings')}  {dim('(' + OK + ' = detected in that experiment)')}")
            place_width = max(len(f"{f}:{l}") for (_, f, l, _), _ in rows) + 2
            print(f"   {dim('location'.ljust(place_width) + ''.join(i.ljust(4) for i in ids))}")
            for (rule, file, line, match), found_in in rows:
                marks = "".join((green(OK) if i in found_in else dim("·")) + "   " for i in ids)
                print(f"   {f'{file}:{line}':<{place_width}}{marks}{dim(short_rule(rule))}")
        write_reports(results)
        print(f"\n   {dim('results')}   {RESULTS_DIR}/<experiment>/findings.json  and  cbom.json")
        print(f"   {dim('reports')}   {RESULTS_DIR}/findings.csv  and  comparison.md  and  versions.txt")
    print(f"   {dim('logs')}      {LOG_DIR}")
    print(f"   {dim('total')}     {duration(time.time() - started)}\n")


def main():
    command = ARGS.command
    started = time.time()
    setup_steps = 4
    steps = Steps({"all": setup_steps + 1, "setup": setup_steps, "experiments": 1}[command] + (0 if command == "setup" else len(EXPERIMENTS)))

    print(f"\n  {bold('CBOM experiments  ·  Vanetza  ·  SCANOSS crypto-finder')}")
    print(f"  {dim('target')}   {VANETZA_ROOT}")
    print(f"  {dim('scope')}    {', '.join(SCAN_SOURCES)}")
    print(f"  {dim('tool')}     {FINDER_REPO[:-4]}  +  OpenGrep {OPENGREP_VERSION}")
    print(f"  {dim('rules')}    " + ("remote SCANOSS ruleset (API key given)" if REMOTE else f"{RULES_REPO[:-4]}  (offline)"))

    results = []
    try:
        if command in ("all", "setup"):
            steps.start("Prerequisites");        check_prerequisites()
            steps.start("open-crypto-rules");    prepare_rules()
            steps.start("crypto-finder");        build_finder()
            steps.start("OpenGrep");             install_opengrep()
        if command in ("all", "experiments"):
            results = run_experiments(steps)
    except Fail as error:
        print(f"\n   {red(BAD)} {red('error:')} {error}", file=sys.stderr)
        sys.exit(1)
    except subprocess.CalledProcessError as error:
        print(f"\n   {red(BAD)} {red('error:')} command failed (exit {error.returncode}): {' '.join(map(str, error.cmd))}", file=sys.stderr)
        sys.exit(1)
    except OSError as error:  # includes network errors from urllib
        print(f"\n   {red(BAD)} {red('error:')} {error}", file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        print("\n   interrupted", file=sys.stderr)
        sys.exit(130)
    print_summary(results, started)


if __name__ == "__main__":
    main()