#!/usr/bin/env python3
"""Install DynamicCBOM (eBPF run-time tracing), build Vanetza, record the crypto calls Vanetza makes while it runs,
and measure how much of the scoped source code those runs execute.

Writes results/<experiment>/{trace.log,cbom.json}, results/components.csv and results/comparison.md, and
results/coverage/ (what the same runs execute: per experiment, a gcovr report; plus summary.md and files.csv).

Location: <vanetza>/cbom/dynamic-cbom/run.py
Usage:    ./run.py [all|setup|experiments|coverage]        (default: all)
Env vars: INSTALL_DEPS=1        apt-install missing packages (needs sudo)
          ONLY=E0-sanity,E1-security-tests   run a subset of the traced experiments
          REBUILD=1             rebuild the Vanetza copy (and its coverage build) and reinstall DynamicCBOM
          NO_COLOR=1            plain output
          DYNAMIC_CBOM_REF      git branch, tag or commit of DynamicCBOM (default: the default branch)
Needs sudo: bpftrace (eBPF) must run as root, and it runs the traced program as root too. The coverage step does not.
"""
import argparse
import atexit
import csv
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

# ----------------------------------------------------------------------------- arguments
parser = argparse.ArgumentParser(add_help=False)
parser.add_argument("command", nargs="?", default="all", choices=["all", "setup", "experiments", "coverage"])
parser.add_argument("-h", "--help", action="store_true")
ARGS = parser.parse_args()
if ARGS.help:
    sys.exit(__doc__)

# ----------------------------------------------------------------------------- settings
HERE = Path(__file__).resolve().parent
VANETZA_ROOT = Path(os.environ.get("VANETZA_ROOT", HERE.parent.parent))
WORK_DIR = Path(os.environ.get("WORK_DIR", HERE / "work"))
RESULTS_DIR = Path(os.environ.get("RESULTS_DIR", HERE / "results"))
LOG_DIR = WORK_DIR / "logs"

DYN_REPO = "https://github.com/SEG-UNIBE/DynamicCBOM.git"
DYN_DIR = WORK_DIR / "DynamicCBOM"
DYN_SRC = DYN_DIR / "src"  # DynamicCBOM only works when started from this folder (relative paths)
VENV = WORK_DIR / "venv"
DYN_CLI = VENV / "bin" / "dynamic-cbom"
SANITY_BIN = WORK_DIR / "openssl_all"  # DynamicCBOM's own test program, built from its source

VANETZA_SRC = WORK_DIR / "vanetza-src"  # copy of the Vanetza tree; the original is never modified
VANETZA_BUILD = WORK_DIR / "vanetza-build"
CERTIFY_OUT = WORK_DIR / "certify-out"

# Coverage: a second build of the same copy with gcc's --coverage, run with the same programs as E1 and E2 (no tracing).
COVERAGE_BUILD = WORK_DIR / "vanetza-build-coverage"
COVERAGE_CERTIFY_OUT = WORK_DIR / "certify-out-coverage"
COVERAGE_DIR = RESULTS_DIR / "coverage"
GCOVR = VENV / "bin" / "gcovr"
SCOPE = ["vanetza/security", "tools/certify"]  # the sources every analysis tool scans
TEST_DIR = "vanetza/security/tests"  # test code is what does the executing, so it is not measured
SECURITY_TESTS_CMAKE = "vanetza/security/tests/CMakeLists.txt"
# GoogleTest 1.10.0 (downloaded by Vanetza's CMake) does not compile with a current GCC: it uses uintptr_t without
# including <cstdint>. Forcing that include fixes it without touching any source file.
CMAKE_OPTIONS = ["-DCMAKE_BUILD_TYPE=Release", "-DVANETZA_WITH_OPENSSL=ON", "-DBUILD_TESTS=ON", "-DBUILD_CERTIFY=ON",
                 "-DCMAKE_CXX_FLAGS=-include cstdint"]
# Same build, plus coverage. -O0 so that every source line maps to code (optimised code gives misleading line counts).
COVERAGE_OPTIONS = ["-DCMAKE_BUILD_TYPE=Release", "-DVANETZA_WITH_OPENSSL=ON", "-DBUILD_TESTS=ON", "-DBUILD_CERTIFY=ON",
                    "-DCMAKE_CXX_FLAGS=-include cstdint --coverage", "-DCMAKE_CXX_FLAGS_RELEASE=-O0 -g -DNDEBUG"]
# tools/socktap is out of scope for the whole benchmark. Its CMake line is unconditional and needs Zenoh,
# Fast-DDS, prometheus-cpp, mosquitto and libgps, so it is removed from the build copy.
PATCHED_LINE = "add_subdirectory(tools/socktap)"

# apt packages: command or dpkg name -> package
APT_COMMANDS = {"git": "git", "make": "make", "cmake": "cmake", "g++": "build-essential", "bpftrace": "bpftrace"}
APT_LIBRARIES = ["libssl-dev", "libcrypto++-dev", "libboost-dev", "libboost-date-time-dev", "libboost-program-options-dev"]
APT_GEOGRAPHICLIB = ["libgeographiclib-dev", "libgeographic-dev"]  # package name differs between releases
MIN_PYTHON = (3, 12)


@dataclass
class Experiment:
    name: str
    description: str
    runs: Optional[Callable] = None  # () -> [(label, [command ...]), ...], each one traced separately
    prepare: Optional[Callable] = None  # runs before the first trace
    combine: tuple = ()  # names of experiments whose traces are merged instead of running anything


def security_test_binaries(build=VANETZA_BUILD):
    """One GTest executable per add_gtest() in vanetza/security/tests: [(target, path), ...]."""
    text = (VANETZA_ROOT / SECURITY_TESTS_CMAKE).read_text()
    return [(f"GTest_{name}", build / "tests" / f"GTest_{name}") for name in re.findall(r"add_gtest\((\w+)", text)]


def security_test_runs(build=VANETZA_BUILD):
    return [(target, [str(path)]) for target, path in security_test_binaries(build)]


def certify_runs(build=VANETZA_BUILD, out_dir=CERTIFY_OUT):
    certify, out = str(build / "bin" / "certify"), out_dir
    return [
        ("generate-key-root", [certify, "generate-key", f"{out}/root.key"]),
        ("generate-key-aa", [certify, "generate-key", f"{out}/aa.key"]),
        ("generate-key-ticket", [certify, "generate-key", f"{out}/ticket.key"]),
        ("extract-public-key", [certify, "extract-public-key", "--private-key", f"{out}/root.key", f"{out}/root.pub"]),
        ("generate-root", [certify, "generate-root", "--subject-key", f"{out}/root.key", f"{out}/root.cert"]),
        ("generate-aa", [certify, "generate-aa", "--sign-key", f"{out}/root.key", "--sign-cert", f"{out}/root.cert",
                         "--subject-key", f"{out}/aa.key", f"{out}/aa.cert"]),
        ("generate-ticket", [certify, "generate-ticket", "--sign-key", f"{out}/aa.key", "--sign-cert", f"{out}/aa.cert",
                             "--subject-key", f"{out}/ticket.key", f"{out}/ticket.cert"]),
        ("extract-public-key-cert", [certify, "extract-public-key", "--certificate", f"{out}/ticket.cert", f"{out}/ticket.pub"]),
        ("show-certificate", [certify, "show-certificate", f"{out}/ticket.cert"]),
    ]


def prepare_certify():
    reclaim(CERTIFY_OUT)
    shutil.rmtree(CERTIFY_OUT, ignore_errors=True)
    CERTIFY_OUT.mkdir(parents=True)


EXPERIMENTS = [
    Experiment("E0-sanity", "DynamicCBOM's own OpenSSL test program. Checks that the probes work on this machine.",
               runs=lambda: [("openssl_all", [str(SANITY_BIN)])], prepare=lambda: build_sanity_program()),
    Experiment("E1-security-tests", "Every unit test of vanetza/security, each run on its own (only a few of them call a crypto backend).",
               runs=security_test_runs),
    Experiment("E2-certify", "The certify tool: three keys, a root, an authorization authority and a ticket certificate.",
               runs=certify_runs, prepare=prepare_certify),
    Experiment("E3-combined", "E1 and E2 merged into one CBOM: everything the run-time tracing saw.",
               combine=("E1-security-tests", "E2-certify")),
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


def run_task(label, cmd, cwd=None, env=None, status=last_line, must_succeed=True, quiet=False):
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
        if not quiet:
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




# ----------------------------------------------------------------------------- sudo
def ensure_sudo():
    """eBPF needs root. Ask for the password once and keep the sudo ticket alive while the script runs."""
    if subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode != 0:
        info("sudo is needed for apt and bpftrace")
        if subprocess.run(["sudo", "-v"]).returncode != 0:
            raise Fail("sudo authentication failed")
    if getattr(ensure_sudo, "keepalive", False):
        return
    ensure_sudo.keepalive = True

    def refresh():
        while True:
            time.sleep(60)
            subprocess.run(["sudo", "-n", "-v"], capture_output=True)

    threading.Thread(target=refresh, daemon=True).start()


def reclaim(*paths):
    """bpftrace runs the traced program as root. Give the files it created back to the current user."""
    existing = [str(p) for p in paths if Path(p).exists()]
    if existing:
        subprocess.run(["sudo", "-n", "chown", "-R", f"{os.getuid()}:{os.getgid()}", *existing], capture_output=True)


# ----------------------------------------------------------------------------- setup steps
def package_installed(package):
    return subprocess.run(["dpkg", "-s", package], capture_output=True).returncode == 0


def package_available(package):
    done = subprocess.run(["apt-cache", "show", package], capture_output=True)
    return done.returncode == 0 and bool(done.stdout)


def missing_packages():
    missing = [package for command, package in APT_COMMANDS.items() if not shutil.which(command)]
    missing += [package for package in APT_LIBRARIES if not package_installed(package)]
    if not any(package_installed(package) for package in APT_GEOGRAPHICLIB):
        missing.append(next((p for p in APT_GEOGRAPHICLIB if package_available(p)), APT_GEOGRAPHICLIB[0]))
    if subprocess.run([sys.executable, "-c", "import venv, ensurepip"], capture_output=True).returncode != 0:
        missing.append("python3-venv")
    return list(dict.fromkeys(missing))


def openssl_version():
    version = output_of(["pkg-config", "--modversion", "openssl"])
    if version == "?" or not version[0].isdigit():
        version = output_of(["openssl", "version"])
    return version


def check_prerequisites():
    if sys.version_info < MIN_PYTHON:
        raise Fail(f"Python {MIN_PYTHON[0]}.{MIN_PYTHON[1]}+ is required (DynamicCBOM), found {sys.version.split()[0]}")
    for folder in (WORK_DIR, RESULTS_DIR):
        if " " in str(folder):
            raise Fail(f"'{folder}' contains a space; bpftrace -c would split the command. Use a path without spaces.")
    for folder in ("vanetza/security", "tools/certify"):
        if not (VANETZA_ROOT / folder).is_dir():
            raise Fail(f"{VANETZA_ROOT / folder} not found; is {VANETZA_ROOT} the Vanetza source tree?")

    packages = missing_packages()
    if packages and os.environ.get("INSTALL_DEPS") == "1":
        ensure_sudo()
        run_task("Updating package lists", ["sudo", "-n", "apt-get", "update"])
        run_task("Installing " + " ".join(packages),
                 ["sudo", "-n", "env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y", *packages])
        packages = missing_packages()
    if packages:
        raise Fail(f"missing: {' '.join(packages)}  (run with INSTALL_DEPS=1 to install them with apt)")

    version = openssl_version()
    match = re.match(r"(?:OpenSSL )?(\d+)\.", version)
    if match and int(match.group(1)) < 3:
        raise Fail(f"OpenSSL 3 is required (DynamicCBOM probes the OpenSSL 3 fetch functions), found {version}")
    ok(f"build tools, bpftrace, Python {sys.version.split()[0]}, OpenSSL {version}")


def clone(label, repo, folder, ref):
    """Clone a repository (once) and optionally check out a branch, tag or commit."""
    if not (folder / ".git").is_dir():
        run_task(f"Cloning {label}", ["git", "clone", "--progress", repo, str(folder)])
    if ref:
        run_task(f"Checking out {ref}", ["git", "-C", str(folder), "checkout", "-q", ref])
    head = output_of(["git", "log", "-1", "--format=%h  %s"], cwd=folder)
    ok(f"{label} at {head[:70]}")


def install_dynamic_cbom():
    WORK_DIR.mkdir(parents=True, exist_ok=True)
    clone("DynamicCBOM", DYN_REPO, DYN_DIR, os.environ.get("DYNAMIC_CBOM_REF"))
    if os.environ.get("REBUILD") == "1":
        shutil.rmtree(VENV, ignore_errors=True)
    if DYN_CLI.exists():
        ok(f"already installed {dim('(REBUILD=1 to reinstall)')}")
    else:
        run_task("Creating the Python environment", [sys.executable, "-m", "venv", str(VENV)])
        run_task("Installing DynamicCBOM and its Python packages", [str(VENV / "bin" / "pip"), "install", str(DYN_DIR)])

    # DynamicCBOM expects ./bpftrace in its src folder (it would download a binary of unknown CPU type);
    # point it at the bpftrace that apt installed instead.
    link = DYN_SRC / "bpftrace"
    if link.is_symlink() and not link.exists():
        link.unlink()
    if not link.exists():
        link.symlink_to(shutil.which("bpftrace"))
    run_task("Building the bpftrace probes (dynamic-cbom install-dependencies)", [str(DYN_CLI), "install-dependencies"], cwd=DYN_SRC)
    if not (DYN_SRC / "probes" / "build" / "combined_probes.bt").exists():
        raise Fail("probes/build/combined_probes.bt was not built; see the logs in " + str(LOG_DIR))
    exclude_tls_probes()
    ok(f"{output_of(['bpftrace', '--version'])}  {dim('-> ' + str(link.resolve()))}")


def exclude_tls_probes():
    """Rebuild combined_probes.bt without tls.bt.

    With the bpftrace from apt (0.25.0) the combined script aborts while compiling ("Assertion getTypeAllocSize(ty) <= 256
    failed"); tls.bt is the file that triggers it (algorithms.bt + tls.bt is enough, the other files combine fine).
    Vanetza does not use TLS, so those probes could not fire anyway. tls.bt also holds the END block that clears @arg0 so
    bpftrace does not dump the map into the log; that block is kept."""
    probes = DYN_SRC / "probes"
    parts = [p for p in sorted(probes.glob("*.bt")) if p.name != "tls.bt"]
    text = "\n".join(p.read_text() for p in parts)
    text += "\n\nEND {\n  clear(@arg0);\n}\n"
    (probes / "build" / "combined_probes.bt").write_text(text)
    ok("probe script built without tls.bt (it crashes bpftrace 0.25; Vanetza has no TLS)")


def ignore_for_copy(directory, names):
    """Skip the .git folder, the cbom folder (all our own work) and old build output at the top of the tree."""
    top = Path(directory) == VANETZA_ROOT
    skip = {".git", "cbom", "build", "bin", "CMakeCache.txt", "CMakeFiles"}
    return [name for name in names if name == ".git" or (top and name in skip)]


def patch_cmake(path):
    lines = path.read_text().splitlines(keepends=True)
    kept = [line for line in lines if line.strip() != PATCHED_LINE]
    if len(kept) != len(lines) - 1:
        raise Fail(f"could not remove '{PATCHED_LINE}' from {path} (found {len(lines) - len(kept)} times)")
    path.write_text("".join(kept))


def build_vanetza():
    if os.environ.get("REBUILD") == "1":
        shutil.rmtree(VANETZA_SRC, ignore_errors=True)
        shutil.rmtree(VANETZA_BUILD, ignore_errors=True)
    if VANETZA_SRC.exists():
        info("source copy exists; REBUILD=1 refreshes it from the repository")
    else:
        shutil.copytree(VANETZA_ROOT, VANETZA_SRC, ignore=ignore_for_copy)
        patch_cmake(VANETZA_SRC / "CMakeLists.txt")
        ok(f"copied the Vanetza tree to {dim(str(VANETZA_SRC))}, without tools/socktap")

    info("configuring downloads GoogleTest 1.10.0 from github.com (needs network)")
    def configure():
        run_task("Configuring Vanetza (cmake)", ["cmake", "-S", str(VANETZA_SRC), "-B", str(VANETZA_BUILD), *CMAKE_OPTIONS])
        return re.search(r"^\.\.\. certify$", output_of(["cmake", "--build", str(VANETZA_BUILD), "--target", "help"]), re.M)

    # cmake skips certify when Boost program_options is missing, and caches that answer: configure again from scratch once
    if not configure():
        warn("certify is not a build target; configuring again from a clean build folder")
        shutil.rmtree(VANETZA_BUILD, ignore_errors=True)
        if not configure():
            raise Fail("certify is not a build target. cmake probably skipped it: look for 'Skip build of certify' in "
                       f"{LOG_DIR} (needs libboost-program-options-dev)")
    tests = [target for target, _ in security_test_binaries()]
    run_task(f"Building certify and {len(tests)} security tests", ["cmake", "--build", str(VANETZA_BUILD), "--target", "certify", *tests,
                                                                    "-j", str(os.cpu_count() or 2)])
    missing = [str(path) for path in [VANETZA_BUILD / "bin" / "certify", *[p for _, p in security_test_binaries()]] if not path.exists()]
    if missing:
        raise Fail("not built: " + ", ".join(missing))
    ok(f"certify and {len(tests)} security test programs, OpenSSL backend (VANETZA_WITH_OPENSSL=ON)")


def build_sanity_program():
    source = DYN_SRC / "testPrograms" / "openssl_all.cpp"
    run_task("Compiling DynamicCBOM's openssl_all test program", ["g++", "-std=c++17", "-Wall", str(source), "-lcrypto", "-o", str(SANITY_BIN)])


# ----------------------------------------------------------------------------- experiments
def count_events(log):
    return sum(1 for line in log.read_text(errors="replace").splitlines() if "|" in line)


def read_cbom(path):
    """CBOM components as [(name, primitive, function, parameter set), ...], one entry per component."""
    found = []
    for component in json.loads(path.read_text()).get("components") or []:
        properties = component.get("cryptoProperties", {}).get("algorithmProperties", {})
        functions = properties.get("cryptoFunctions")
        functions = ", ".join(map(str, functions)) if isinstance(functions, list) else str(functions or "")
        found.append((component.get("name", "?"), str(properties.get("primitive") or "?"),
                      functions or "-", str(properties.get("parameterSetIdentifier") or "")))
    return found


def run_experiment(experiment):
    folder = RESULTS_DIR / experiment.name
    reclaim(folder)
    shutil.rmtree(folder, ignore_errors=True)
    (folder / "logs").mkdir(parents=True)
    trace_log, cbom_json = folder / "trace.log", folder / "cbom.json"
    started = time.time()
    result = {"name": experiment.name, "description": experiment.description, "runs": 0, "runs_with_events": 0,
              "events": 0, "components": [], "state": "failed", "note": ""}

    if experiment.combine:
        parts = []
        for other in experiment.combine:
            path = RESULTS_DIR / other / "trace.log"
            if not path.exists():
                raise Fail(f"{experiment.name} merges the trace of {other}, which has not been run")
            parts.append(path.read_text())
        trace_log.write_text("".join(parts))
        info("merged the traces of " + ", ".join(experiment.combine))
    else:
        if experiment.prepare:
            experiment.prepare()
        runs = experiment.runs()
        absent = [command[0] for _, command in runs if not Path(command[0]).exists()]
        if absent:
            raise Fail(f"not found: {absent[0]}  (run ./run.py setup)")
        pieces = []
        for number, (label, command) in enumerate(runs, 1):
            log = folder / "logs" / f"{label}.log"
            run_task(f"Tracing [{number}/{len(runs)}] {label}",
                     [str(DYN_CLI), "run-new-target", "--log-file", str(log), "--", *command],
                     cwd=DYN_SRC, must_succeed=False, quiet=True)
            reclaim(log)
            result["runs"] += 1
            if log.exists() and count_events(log):
                result["runs_with_events"] += 1
                pieces.append(log.read_text(errors="replace"))
        trace_log.write_text("".join(pieces))
        ok(f"{result['runs_with_events']} of {result['runs']} traced programs made OpenSSL calls the probes saw")

    result["events"] = count_events(trace_log)
    if result["events"]:
        succeeded, _ = run_task("Converting the trace to a CycloneDX CBOM",
                                [str(DYN_CLI), "parse-log", str(trace_log), "--output-path", str(cbom_json), "--verbose"],
                                cwd=DYN_SRC, must_succeed=False)
        if succeeded and cbom_json.exists():
            result["components"] = read_cbom(cbom_json)
    reclaim(folder, CERTIFY_OUT, DYN_SRC)
    result["seconds"] = time.time() - started
    result["state"] = "ok" if result["components"] else "empty"
    if not result["events"]:
        warn("the probes recorded no events")
    else:
        count = f"{len(result['components'])} component(s)"
        ok(f"{result['events']} trace events -> {bold(count)} in the CBOM")
    for name, primitive, function, parameter in sorted(set(result["components"])):
        print(f"       {name:<30} {primitive:<12} {function}  {dim(parameter)}")
    return result


def sanity_note(result):
    truth = DYN_SRC / "tests" / "ground_truth" / "openssl_all_cbom_gt.json"
    if truth.exists():
        expected = len(json.loads(truth.read_text()).get("components") or [])
        result["note"] = f"DynamicCBOM's ground truth lists {expected} components for this program"


def run_experiments(steps):
    steps.start("Preparing the trace session")
    ensure_sudo()
    for path in (DYN_CLI, DYN_SRC / "bpftrace", DYN_SRC / "probes" / "build" / "combined_probes.bt"):
        if not path.exists():
            raise Fail(f"{path} not found; run: ./run.py setup")
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    write_versions()
    ok("sudo ready, DynamicCBOM and the probes are installed")

    results = []
    for experiment in EXPERIMENTS:
        steps.start(f"Experiment {bold(experiment.name)} {dim(experiment.description)}")
        result = run_experiment(experiment)
        if experiment.name == "E0-sanity":
            sanity_note(result)
            if not result["events"]:
                raise Fail("the sanity run recorded nothing, so the probes do not work here. See "
                           f"{RESULTS_DIR / experiment.name / 'logs'} and {LOG_DIR}")
        results.append(result)
    return results


def write_versions():
    """Record what was run, so the results can be reproduced."""
    lines = [
        f"date:           {time.strftime('%Y-%m-%d %H:%M:%S %z')}",
        f"vanetza:        {output_of(['git', 'rev-parse', 'HEAD'], cwd=VANETZA_ROOT)}",
        f"  build:        cmake {' '.join(CMAKE_OPTIONS)}",
        f"  patch:        '{PATCHED_LINE}' removed from the build copy (tools/socktap is out of scope and not built)",
        f"dynamic-cbom:   {output_of(['git', 'rev-parse', 'HEAD'], cwd=DYN_DIR)}",
        f"bpftrace:       {output_of(['bpftrace', '--version'])}",
        f"openssl:        {openssl_version()}",
        f"kernel:         {platform.release()} {platform.machine()}",
        f"cmake:          {output_of(['cmake', '--version']).splitlines()[0]}",
        f"g++:            {output_of(['g++', '--version']).splitlines()[0]}",
    ]
    (RESULTS_DIR / "versions.txt").write_text("\n".join(lines) + "\n")


# ----------------------------------------------------------------------------- coverage of the scoped source
COVERAGE_EXPERIMENTS = ["E1-security-tests", "E2-certify", "E3-combined"]  # same programs as the traced experiments
CRYPTO_INCLUDE = re.compile(r'#\s*include\s*[<"](?:openssl|cryptopp)/')


def build_coverage():
    """Build certify and the security tests a second time, with --coverage, in their own build folder."""
    if os.environ.get("REBUILD") == "1":
        shutil.rmtree(COVERAGE_BUILD, ignore_errors=True)
    if not (VANETZA_SRC / "CMakeLists.txt").exists():
        raise Fail(f"{VANETZA_SRC} not found; run: ./run.py setup")
    if not shutil.which("gcov"):
        raise Fail("gcov not found (it comes with g++, package build-essential)")
    if not GCOVR.exists():
        if not VENV.exists():
            raise Fail(f"{VENV} not found; run: ./run.py setup")
        run_task("Installing gcovr (coverage reports)", [str(VENV / "bin" / "pip"), "install", "gcovr"])
    info("Vanetza is compiled with gcc --coverage and no optimisation; the test programs are only the workload, they are not measured")
    run_task("Configuring the coverage build (cmake)", ["cmake", "-S", str(VANETZA_SRC), "-B", str(COVERAGE_BUILD), *COVERAGE_OPTIONS])
    tests = [target for target, _ in security_test_binaries(COVERAGE_BUILD)]
    run_task(f"Building Vanetza (security library, certify) with coverage, and the {len(tests)} test programs that run it", ["cmake", "--build", str(COVERAGE_BUILD), "--target", "certify", *tests,
                                                                                  "-j", str(os.cpu_count() or 2)])
    missing = [str(p) for p in [COVERAGE_BUILD / "bin" / "certify", *[p for _, p in security_test_binaries(COVERAGE_BUILD)]] if not p.exists()]
    if missing:
        raise Fail("not built: " + ", ".join(missing))


def gcovr_capture_args():
    """gcovr arguments that read the build folder and keep only the scoped sources (not their tests)."""
    root = str(VANETZA_SRC)
    args = [str(GCOVR), "--root", root, "--object-directory", str(COVERAGE_BUILD),
            "--exclude-throw-branches", "--exclude-unreachable-branches"]  # exception paths would swamp the branch counts
    for folder in SCOPE:
        args += ["--filter", re.escape(f"{root}/{folder}/")]
    return args + ["--exclude", re.escape(f"{root}/{TEST_DIR}/")]


def prepare_certify_coverage():
    shutil.rmtree(COVERAGE_CERTIFY_OUT, ignore_errors=True)
    COVERAGE_CERTIFY_OUT.mkdir(parents=True)


def collect_coverage(name, runs, prepare=None):
    """Run each program once, then write results/coverage/<name>/coverage.json with what executed."""
    absent = [command[0] for _, command in runs if not Path(command[0]).exists()]
    if absent:
        raise Fail(f"not found: {absent[0]}")
    for path in COVERAGE_BUILD.rglob("*.gcda"):  # counters from an earlier run would add up
        path.unlink()
    if prepare:
        prepare()
    failed = []
    for number, (label, command) in enumerate(runs, 1):
        done, _ = run_task(f"{name}: running [{number}/{len(runs)}] {label}", command, must_succeed=False, quiet=True)
        if not done:
            failed.append(label)
    folder = COVERAGE_DIR / name
    shutil.rmtree(folder, ignore_errors=True)
    folder.mkdir(parents=True)
    run_task(f"{name}: reading the coverage counters", [*gcovr_capture_args(), "--json", str(folder / "coverage.json")], quiet=True)
    text = f"{name}: {len(runs) - len(failed)} of {len(runs)} programs exited normally"
    (ok if not failed else warn)(text + (f"; not normally: {', '.join(failed)}" if failed else ""))


def write_gcovr_reports(name):
    folder = COVERAGE_DIR / name
    (folder / "html").mkdir(exist_ok=True)
    run_task(f"{name}: writing the reports", [str(GCOVR), "--root", str(VANETZA_SRC), "--add-tracefile", str(folder / "coverage.json"),
                                              "--json-summary", str(folder / "summary.json"), "--txt", str(folder / "coverage.txt"),
                                              "--html-details", str(folder / "html" / "index.html")], quiet=True)


def read_coverage(name):
    """{source file relative to the Vanetza tree: its line / branch / function totals} for one experiment."""
    data = json.loads((COVERAGE_DIR / name / "summary.json").read_text())
    return {entry["filename"]: entry for entry in data["files"]}


def scope_of(filename):
    return next((folder for folder in SCOPE if filename.startswith(folder + "/")), None)


def pct(covered, total):
    return f"{covered * 100 / total:.0f}%" if total else "-"


def scope_rows(data):
    """[(scope folder, {experiment: (lines run, lines, branches run, branches)})] for the folders that were built."""
    rows = []
    for folder in SCOPE:
        row = {}
        for name, files in data.items():
            mine = [f for filename, f in files.items() if scope_of(filename) == folder]
            row[name] = tuple(sum(f[key] for f in mine) for key in ("line_covered", "line_total", "branch_covered", "branch_total"))
        rows.append((folder, row))
    return rows


def crypto_files(files):
    """Files with code that include OpenSSL or Crypto++ headers: where the crypto library calls are written."""
    return sorted(f for f in files if CRYPTO_INCLUDE.search((VANETZA_SRC / f).read_text(errors="replace")))


def sources_not_compiled():
    """Scoped .cpp files with no coverage data at all: they were not compiled in this build."""
    seen = set(read_coverage("E3-combined"))
    not_compiled = []
    for folder in SCOPE:
        for path in sorted((VANETZA_SRC / folder).rglob("*")):
            rel = path.relative_to(VANETZA_SRC).as_posix()
            if path.suffix not in (".cpp", ".cc", ".c") or rel.startswith(TEST_DIR + "/") or rel in seen:
                continue
            not_compiled.append(rel)
    return not_compiled


def coverage_summary_lines(data, markdown=False):
    """The tables shown on screen and written to summary.md. data = {experiment: {file: totals}}."""
    ids = [n.split("-")[0] for n in data]
    combined = data["E3-combined"]
    not_compiled = sources_not_compiled()
    out = []
    row = (lambda *cells: "| " + " | ".join(map(str, cells)) + " |") if markdown else None

    if markdown:
        out += ["# Coverage of the scoped source", "",
                "Lines executed by the same programs as the traced experiments, run once without tracing.", "",
                "| scope | lines | " + " | ".join(f"{i} lines run" for i in ids) + " | branches | E3 branches run |", "|---|---|" + "---|" * (len(ids) + 2)]
    else:
        out.append(f"{bold('Lines executed')}  {dim('(share of the executable lines in each scope folder)')}")
        out.append(dim("scope".ljust(20) + "lines".rjust(7) + "".join(i.rjust(7) for i in ids) + "   branches (E3)"))
    for folder, rows in scope_rows(data):
        _, lines, branch_run, branches = rows["E3-combined"]
        cells = [pct(rows[n][0], rows[n][1]) for n in data]
        if markdown:
            out.append(row(folder, lines, *cells, branches, pct(branch_run, branches)))
        else:
            out.append(f"{folder:<20}{lines:>7}" + "".join(c.rjust(7) for c in cells) + f"   {pct(branch_run, branches)} of {branches}")

    crypto = crypto_files(combined)
    out.append("")
    out.append("## Files that include OpenSSL or Crypto++ headers" if markdown else bold("Files that include OpenSSL or Crypto++ headers"))
    if markdown:
        out += ["", "| file | lines | " + " | ".join(f"{i} run" for i in ids) + " |", "|---|---|" + "---|" * len(ids)]
    elif crypto:
        out.append(dim("file".ljust(46) + "lines".rjust(7) + "".join(i.rjust(7) for i in ids)))
    for filename in crypto:
        cells = [pct(data[n][filename]["line_covered"], data[n][filename]["line_total"]) if filename in data[n] else "-" for n in data]
        total = combined[filename]["line_total"]
        out.append(row(filename, total, *cells) if markdown else f"{filename:<46}{total:>7}" + "".join(c.rjust(7) for c in cells))
    if not crypto:
        out.append("none found")

    if not_compiled:
        out += ["", "In scope but not compiled in this build: " + ", ".join(not_compiled)]
    return out


def write_coverage_reports(data):
    (COVERAGE_DIR / "summary.md").write_text("\n".join(coverage_summary_lines(data, markdown=True)) + "\n")
    crypto = set(crypto_files(data["E3-combined"]))
    with open(COVERAGE_DIR / "files.csv", "w", newline="") as f:
        writer = csv.writer(f)
        ids = [n.split("-")[0] for n in data]
        writer.writerow(["file", "scope", "includes_crypto_headers", "lines", *[f"lines_run_{i}" for i in ids],
                         "branches", *[f"branches_run_{i}" for i in ids], "functions", *[f"functions_run_{i}" for i in ids]])
        for filename, entry in sorted(data["E3-combined"].items()):
            get = lambda name, key: data[name][filename][key] if filename in data[name] else 0
            writer.writerow([filename, scope_of(filename), "yes" if filename in crypto else "no", entry["line_total"],
                             *[get(n, "line_covered") for n in data], entry["branch_total"], *[get(n, "branch_covered") for n in data],
                             entry["function_total"], *[get(n, "function_covered") for n in data]])
    lines = [
        f"date:           {time.strftime('%Y-%m-%d %H:%M:%S %z')}",
        f"vanetza:        {output_of(['git', 'rev-parse', 'HEAD'], cwd=VANETZA_ROOT)}",
        f"  build:        cmake {' '.join(COVERAGE_OPTIONS)}",
        f"  scope:        {', '.join(SCOPE)} (tests under {TEST_DIR} are not measured)",
        f"gcov:           {output_of(['gcov', '--version']).splitlines()[0]}",
        f"gcovr:          {output_of([str(GCOVR), '--version']).splitlines()[0]}",
        "workloads:      E1 = the security unit tests, E2 = the certify commands, E3 = both (merged)",
    ]
    (COVERAGE_DIR / "versions.txt").write_text("\n".join(lines) + "\n")


def run_coverage(steps):
    steps.start("Coverage of the scoped source  " + dim("(the programs of E1 and E2, run once without tracing)"))
    build_coverage()
    COVERAGE_DIR.mkdir(parents=True, exist_ok=True)
    collect_coverage("E1-security-tests", security_test_runs(COVERAGE_BUILD))
    collect_coverage("E2-certify", certify_runs(COVERAGE_BUILD, COVERAGE_CERTIFY_OUT), prepare=prepare_certify_coverage)
    folder = COVERAGE_DIR / "E3-combined"
    shutil.rmtree(folder, ignore_errors=True)
    folder.mkdir(parents=True)
    run_task("E3-combined: merging E1 and E2", [str(GCOVR), "--root", str(VANETZA_SRC),
                                               "--add-tracefile", str(COVERAGE_DIR / "E1-security-tests" / "coverage.json"),
                                               "--add-tracefile", str(COVERAGE_DIR / "E2-certify" / "coverage.json"),
                                               "--json", str(folder / "coverage.json")], quiet=True)
    for name in COVERAGE_EXPERIMENTS:
        write_gcovr_reports(name)
    data = {name: read_coverage(name) for name in COVERAGE_EXPERIMENTS}
    write_coverage_reports(data)
    print()
    for line in coverage_summary_lines(data):
        print(f"   {line}" if line else "")
    return data


# ----------------------------------------------------------------------------- summary and main
def evidence_matrix(results):
    """Which (name, primitive, function) appeared in which experiment.

    Returns (experiment ids, rows), rows = [((name, primitive, function), {ids that found it}), ...].
    """
    finished = [r for r in results if r["components"]]
    ids = [r["name"].split("-")[0] for r in finished]
    found = {}
    for r, short in zip(finished, ids):
        for name, primitive, function, _ in r["components"]:
            found.setdefault((name, primitive, function), set()).add(short)
    return ids, sorted(found.items())


def write_reports(results):
    """components.csv (one row per component) and comparison.md (experiments side by side)."""
    with open(RESULTS_DIR / "components.csv", "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["experiment", "name", "primitive", "function", "parameter_set"])
        for r in results:
            for name, primitive, function, parameter in sorted(set(r["components"])):
                writer.writerow([r["name"], name, primitive, function, parameter])

    ids, rows = evidence_matrix(results)
    lines = ["# Experiments", "", "| id | experiment | traced programs | with events | trace events | components | what it runs |",
             "|---|---|---|---|---|---|---|"]
    for r in results:
        lines.append(f"| {r['name'].split('-')[0]} | {r['name']} | {r['runs'] or '-'} | {r['runs_with_events'] or '-'} | "
                     f"{r['events']} | {len(r['components'])} | {r['description']} |")
    lines += ["", "# Components per experiment", "", "| name | primitive | function | " + " | ".join(ids) + " |",
              "|---|---|---|" + "---|" * len(ids)]
    for (name, primitive, function), found_in in rows:
        lines.append(f"| {name} | {primitive} | {function} | " + " | ".join("yes" if i in found_in else "-" for i in ids) + " |")
    (RESULTS_DIR / "comparison.md").write_text("\n".join(lines) + "\n")


def print_summary(results, started, coverage=False):
    print(f"\n{cyan(RULE * 2)} {bold('Summary')}")
    print(f"   {dim('overall')} {bar(1, 1)} {dim('100%')}")
    if results:
        width = max(len(r["name"]) for r in results) + 2
        header = "experiment".ljust(width) + "programs".ljust(10) + "events".ljust(9) + "components".ljust(12) + "time".ljust(8) + "note"
        print(f"\n   {dim('  ' + header)}")
        for r in results:
            icon, paint = {"ok": (OK, green), "empty": (WARN, yellow)}.get(r["state"], (BAD, red))
            programs = f"{r['runs_with_events']}/{r['runs']}" if r["runs"] else "-"
            print(f"   {paint(icon)} {r['name']:<{width}}{programs:<10}{r['events']:<9}{len(r['components']):<12}"
                  f"{duration(r['seconds']):<8}{dim(r['note'][:max(10, WIDTH - width - 45)])}")

        ids, rows = evidence_matrix(results)
        if rows:
            print(f"\n   {bold('Components')}  {dim('(' + OK + ' = seen in that experiment)')}")
            label = lambda n, f: n if f == "-" else f"{n} {f}"
            name_width = max(len(label(n, f)) for (n, _, f), _ in rows) + 2
            print(f"   {dim('component'.ljust(name_width) + ''.join(i.ljust(4) for i in ids))}")
            for (name, primitive, function), found_in in rows:
                marks = "".join((green(OK) if i in found_in else dim("·")) + "   " for i in ids)
                print(f"   {label(name, function):<{name_width}}{marks}{dim(primitive)}")
        write_reports(results)
        print(f"\n   {dim('results')}   {RESULTS_DIR}/<experiment>/trace.log  and  cbom.json")
        print(f"   {dim('reports')}   {RESULTS_DIR}/components.csv  and  comparison.md  and  versions.txt")
    if coverage:
        print(f"   {dim('coverage')}  {COVERAGE_DIR}/summary.md  and  files.csv  and  <experiment>/coverage.txt  and  html/index.html")
    print(f"   {dim('logs')}      {LOG_DIR}")
    print(f"   {dim('total')}     {duration(time.time() - started)}\n")


def main():
    command = ARGS.command
    started = time.time()
    setup_steps = 3
    total = ((setup_steps if command in ("all", "setup") else 0) + (1 + len(EXPERIMENTS) if command in ("all", "experiments") else 0)
             + (1 if command in ("all", "coverage") else 0))
    steps = Steps(total)

    print(f"\n  {bold('CBOM experiments  ·  Vanetza  ·  DynamicCBOM (eBPF run-time tracing)')}")
    print(f"  {dim('target')}   {VANETZA_ROOT}")
    print(f"  {dim('tool')}     {DYN_REPO[:-4]}")
    print(f"  {dim('runs')}     security unit tests and the certify tool, built with the OpenSSL backend")
    print(f"  {dim('scope')}    {', '.join(SCOPE)}  {dim('(coverage is measured on these)')}")

    results = []
    try:
        if command in ("all", "setup"):
            steps.start("Prerequisites");   check_prerequisites()
            steps.start("DynamicCBOM");     install_dynamic_cbom()
            steps.start("Vanetza");         build_vanetza()
        if command in ("all", "experiments"):
            results = run_experiments(steps)
        if command in ("all", "coverage"):
            run_coverage(steps)
    except Fail as error:
        print(f"\n   {red(BAD)} {red('error:')} {error}", file=sys.stderr)
        sys.exit(1)
    except subprocess.CalledProcessError as error:
        print(f"\n   {red(BAD)} {red('error:')} command failed (exit {error.returncode}): {' '.join(map(str, error.cmd))}", file=sys.stderr)
        sys.exit(1)
    except OSError as error:
        print(f"\n   {red(BAD)} {red('error:')} {error}", file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        print("\n   interrupted", file=sys.stderr)
        sys.exit(130)
    print_summary(results, started, coverage=command in ("all", "coverage"))


if __name__ == "__main__":
    main()