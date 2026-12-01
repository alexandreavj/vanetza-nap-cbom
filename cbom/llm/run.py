#!/usr/bin/env python3
"""CBOM from a web chat: build the message to paste into a chat LLM, then check the answers you paste back.

No API and no packages: only the Python standard library. The model is whatever chat you use by hand.

Location: <vanetza>/cbom/llm/run.py
Usage:    ./run.py [all|prepare|check]        (default: all = prepare, then check)
            prepare  builds work/paste/message.txt (the frozen prompt + the whole scoped source), to paste into a new chat
            check    reads the answers you saved in inbox/<label>/N.txt, checks every cited place against the source,
                     and writes results/<label>/run-N/ and results/<label>/summary.md

How to use it:
  1. ./run.py prepare
  2. Open a NEW chat (web search, code tools and memory off if the app lets you), paste work/paste/message.txt, send.
  3. Copy the answer and save it unedited as inbox/<label>/1.txt   (<label> names the app and model, e.g. gemini-app-3.8-flash)
  4. New chat for every run: 2.txt, 3.txt ... (five runs are suggested).
  5. Optional: inbox/<label>/notes.txt with the app, the model name shown, the date, which tools were on, anything unusual.
  6. ./run.py check

Env vars: FORCE=1 redo runs that already exist; NO_COLOR=1 plain output; VANETZA_ROOT, WORK_DIR, INBOX, RESULTS_DIR paths.
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import shutil
import sys
import time
import uuid
from pathlib import Path

# ----------------------------------------------------------------------------- arguments
parser = argparse.ArgumentParser(add_help=False)
parser.add_argument("command", nargs="?", default="all", choices=["all", "prepare", "check"])
parser.add_argument("-h", "--help", action="store_true")
ARGS = parser.parse_args()
if ARGS.help:
    sys.exit(__doc__)

# ----------------------------------------------------------------------------- settings
HERE = Path(__file__).resolve().parent
VANETZA_ROOT = Path(os.environ.get("VANETZA_ROOT", HERE.parent.parent))
WORK_DIR = Path(os.environ.get("WORK_DIR", HERE / "work"))
INPUT_DIR = WORK_DIR / "input"
PASTE_DIR = WORK_DIR / "paste"
INBOX = Path(os.environ.get("INBOX", HERE / "inbox"))
RESULTS_ROOT = Path(os.environ.get("RESULTS_DIR", HERE / "results"))
PROMPT_FILE = HERE / "prompt.md"

# Same scope as the other tools, without the tests (the tests are not part of the LLM input).
SCOPE = ["vanetza/security", "tools/certify"]
TEST_DIR = "vanetza/security/tests"
SUFFIXES = {".cpp", ".hpp", ".h", ".c"}
HEADING = "=== {path} ==="  # the line that starts each file; must match the heading format described in prompt.md
USER_TEMPLATE = "<project>\n{{FILES}}\n</project>\n\nAnalyse the project above and return the CBOM JSON as specified."

FORCE = os.environ.get("FORCE") == "1"
SHIFT_TOLERANCE = 3  # an occurrence this many lines away from the reported one still counts as "shifted"

# ----------------------------------------------------------------------------- output helpers
TTY = sys.stdout.isatty()
COLOR = TTY and not os.environ.get("NO_COLOR")
UTF8 = (sys.stdout.encoding or "").lower().startswith("utf")
OK, BAD, WARN, DOT, RULE = ("✔", "✘", "▲", "•", "━") if UTF8 else ("+", "x", "!", "*", "=")
FULL, EMPTY = ("█", "░") if UTF8 else ("#", "-")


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
    """A step failed; the message is shown to the user and the script stops."""


class Steps:
    """Numbered step headers with an overall progress bar."""

    def __init__(self, total):
        self.total, self.current = total, 0

    def start(self, title):
        percent = self.current * 100 // max(self.total, 1)
        print(f"\n{cyan(RULE * 2)} {bold(f'[{self.current + 1}/{self.total}] {title}')}")
        print(f"   {dim('overall')} {bar(self.current, self.total)} {dim(f'{percent}%')}")
        self.current += 1


def ok(text):
    print(f"   {green(OK)} {text}")


def info(text):
    print(f"   {dim(DOT + ' ' + text)}")


def warn(text):
    print(f"   {yellow(WARN)} {yellow(text)}", file=sys.stderr)


# ----------------------------------------------------------------------------- prompt and input
def read_prompt():
    """(system prompt, user message template). The prompt is the whole content of prompt.md."""
    if not PROMPT_FILE.exists():
        raise Fail(f"{PROMPT_FILE} not found")
    system = PROMPT_FILE.read_text().strip("\n")
    if not system.strip():
        raise Fail(f"{PROMPT_FILE} is empty")
    return system, USER_TEMPLATE


def sha256(data):
    return hashlib.sha256(data if isinstance(data, bytes) else data.encode()).hexdigest()


def scope_files():
    """Sorted repo-relative paths of the source files given to the model."""
    found = []
    for folder in SCOPE:
        base = VANETZA_ROOT / folder
        if not base.is_dir():
            raise Fail(f"{base} not found (set VANETZA_ROOT)")
        for path in base.rglob("*"):
            rel = path.relative_to(VANETZA_ROOT).as_posix()
            if path.is_file() and path.suffix in SUFFIXES and not rel.startswith(TEST_DIR + "/"):
                found.append(rel)
    return sorted(found)


def build_input():
    """Concatenate the scoped sources into one text. Returns (text, files) with
    files = {path: {"offset": leading blank lines removed, "lines": [real file lines]}}."""
    parts, files = [], {}
    for rel in scope_files():
        content = (VANETZA_ROOT / rel).read_text(errors="replace").replace("\r\n", "\n").replace("\r", "\n")
        lines = content.split("\n")
        if lines and lines[-1] == "":
            lines.pop()
        offset = 0
        while offset < len(lines) and not lines[offset].strip():
            offset += 1
        files[rel] = {"offset": offset, "lines": lines}
        parts.append(HEADING.format(path=rel) + "\n" + "\n".join(lines[offset:]))
    return "\n\n".join(parts) + "\n", files


def build_message():
    """Everything that is built from the repository: (message to paste, prompt hash, input hash, files, input text)."""
    system, template = read_prompt()
    text, files = build_input()
    user = template.replace("{{FILES}}", text.rstrip("\n"))
    message = system + "\n\n" + user + "\n"
    return message, sha256(system), sha256(text), files, text


# ----------------------------------------------------------------------------- prepare
def prepare():
    message, prompt_hash, input_hash, files, text = build_message()
    INPUT_DIR.mkdir(parents=True, exist_ok=True)
    PASTE_DIR.mkdir(parents=True, exist_ok=True)
    (INPUT_DIR / "scope.txt").write_text(text)
    (INPUT_DIR / "manifest.json").write_text(json.dumps(
        {rel: {"offset": f["offset"], "lines": len(f["lines"])} for rel, f in files.items()}, indent=1) + "\n")
    (PASTE_DIR / "message.txt").write_text(message)
    total_lines = sum(len(f["lines"]) - f["offset"] for f in files.values())
    ok(f"{len(files)} files, {total_lines} lines, {len(text) // 1000} KB of source")
    ok(f"message to paste: {PASTE_DIR / 'message.txt'}  {dim(f'({len(message) // 1000} KB, about {len(message) // 3500}k tokens, rough estimate)')}")
    info(f"prompt SHA-256 {prompt_hash[:16]}...   input SHA-256 {input_hash[:16]}...")
    print(f"\n   {bold('Now, for each run:')}")
    print("   1. open a NEW chat (web search, code tools and memory off, if the app lets you)")
    print("   2. paste the whole message.txt and send. If the app refuses the size, write that down: it is a result")
    print(f"   3. copy the answer and save it UNEDITED as {INBOX}/<label>/N.txt")
    print("      <label> = app and model, e.g. gemini-app-3.8-flash;  N = 1, 2, 3 ...")
    print("   4. if you had to press 'continue', paste the parts one after the other in the same file and note it")
    print(f"   5. optional {INBOX}/<label>/notes.txt: app, model name shown, date, tools on, anything unusual")
    print("   6. ./run.py check")


# ----------------------------------------------------------------------------- reading the answer
def parse_response(text):
    """Returns (components, status, note). status: ok | repaired | failed."""
    def components_of(data):
        items = data.get("components") if isinstance(data, dict) else None
        return items if isinstance(items, list) else None

    try:
        items = components_of(json.loads(text))
        if items is not None:
            return items, "ok", ""
    except ValueError:
        pass
    candidates = []
    fence = re.search(r"```(?:json)?\s*(.*?)```", text, re.S)
    if fence:
        candidates.append(fence.group(1))
    if "{" in text and "}" in text:
        candidates.append(text[text.index("{"): text.rindex("}") + 1])
    for candidate in candidates:
        try:
            items = components_of(json.loads(candidate))
        except ValueError:
            continue
        if items is not None:
            return items, "repaired", "the JSON was inside a fence or surrounded by text (normal for a chat answer)"
    return [], "failed", "the answer is not a JSON object with a 'components' list"


def salvage(text):
    """The complete component objects at the start of an answer that was cut off (not valid JSON as a whole).
    Only used for a separate file and a section of the report; the answer itself is never changed."""
    start = text.find('"components"')
    bracket = text.find("[", start) if start >= 0 else -1
    if bracket < 0:
        return []
    decoder, i, found = json.JSONDecoder(), bracket + 1, []
    while True:
        while i < len(text) and text[i] in " \t\r\n,":
            i += 1
        if i >= len(text) or text[i] != "{":
            return found
        try:
            obj, i = decoder.raw_decode(text, i)
        except ValueError:
            return found
        found.append(obj)


def squash(text):
    return re.sub(r"\s+", "", text)


def check_occurrence(occ, files):
    """Compare an occurrence with the real source. Returns a dict with the verdict."""
    result = {"location": occ.get("location") if isinstance(occ, dict) else None,
              "model_line": occ.get("line") if isinstance(occ, dict) else None,
              "context": occ.get("additionalContext") if isinstance(occ, dict) else None,
              "verdict": "unverified", "line": None, "reason": "", "source": None}
    if not isinstance(occ, dict):
        result["reason"] = "occurrence is not an object"
        return result
    path, line, context = occ.get("location"), occ.get("line"), occ.get("additionalContext")
    if path not in files:
        result["reason"] = "file is not in the scope"
        return result
    if not isinstance(line, int) or isinstance(line, bool):
        result["reason"] = "line is not an integer"
        return result
    if not isinstance(context, str) or not squash(context):
        result["reason"] = "no quoted code"
        return result
    snippet = squash(re.sub(r"(\.\.\.|…)$", "", context.strip()))
    source = files[path]["lines"]
    real = line + files[path]["offset"]  # line counted from the first non-empty line -> real file line

    def hit(n):
        return 1 <= n <= len(source) and snippet in squash(source[n - 1])

    if 1 <= real <= len(source):
        result["source"] = source[real - 1].strip()  # what is really on the line the model named
    if hit(real):
        result.update(verdict="exact", line=real)
        return result
    for distance in range(1, SHIFT_TOLERANCE + 1):
        for n in (real - distance, real + distance):
            if hit(n):
                result.update(verdict="shifted", line=n, reason=f"{n - real:+d} lines", source=source[n - 1].strip())
                return result
    result["reason"] = "quoted code not found at or near that line" if 1 <= real <= len(source) else "line out of range"
    return result


def asset_key(component):
    """Name + primitive, normalised, to recognise the same asset in different runs."""
    name = component.get("name") if isinstance(component, dict) else None
    primitive = ((component.get("cryptoProperties") or {}).get("algorithmProperties") or {}).get("primitive") if isinstance(component, dict) else None
    return re.sub(r"[^a-z0-9]+", "", str(name).lower()) + "|" + str(primitive or "?").lower()


def check_components(items, files):
    checked, malformed = [], 0
    for index, component in enumerate(items):
        if not isinstance(component, dict):
            malformed += 1
            continue
        occurrences = (component.get("evidence") or {}).get("occurrences")
        occurrences = occurrences if isinstance(occurrences, list) else []
        checked.append({"index": index, "name": component.get("name"), "key": asset_key(component),
                        "primitive": ((component.get("cryptoProperties") or {}).get("algorithmProperties") or {}).get("primitive"),
                        "occurrences": [check_occurrence(o, files) for o in occurrences]})
    return checked, malformed


def process_run(text, files):
    """Parse and verify one answer. Nothing is changed in the model's components: they are returned as the
    model wrote them ("items"), and the checks go into separate lists."""
    items, status, note = parse_response(text)
    checked, malformed = check_components(items, files)
    partial = salvage(text) if status == "failed" else []
    partial_checked, _ = check_components(partial, files)
    return {"status": status, "note": note, "malformed": malformed, "checked": checked, "items": items,
            "partial": partial, "partial_checked": partial_checked}


def count(checked, verdict):
    return sum(1 for c in checked for v in c["occurrences"] if v["verdict"] == verdict)


def cyclonedx(components, meta):
    bom = {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "metadata": {
            "timestamp": meta["date"],
            "tools": {"components": [{"type": "service", "name": "LLM web chat", "version": meta["model"]}]},
            "properties": [{"name": "cbom:prompt-sha256", "value": meta["prompt_sha256"]},
                           {"name": "cbom:run", "value": str(meta["run"])},
                           {"name": "cbom:answer-parse", "value": meta["parse"]},
                           {"name": "cbom:note", "value": "components are exactly as the model returned them; "
                                                          "occurrence lines count from the first non-empty line of each file (see report.md)"}],
        },
        "components": components,
    }
    if meta["parse"] == "failed":
        bom["metadata"]["properties"].append({"name": "cbom:warning", "value":
            "the answer is not valid JSON (see response.txt), so no component could be read; an empty list here does not mean "
            "that the model found nothing"})
    return bom


# ----------------------------------------------------------------------------- the runs
def run_dir(label, n):
    return RESULTS_ROOT / label / f"run-{n}"


def cell(text):
    return str(text if text is not None else "-").replace("|", "\\|").replace("`", "'")[:90]


def report_rows(checked):
    rows = []
    for c in checked:
        if not c["occurrences"]:
            rows.append(f"| {cell(c['name'])} | {cell(c['primitive'])} | - | - | - | no occurrences | |")
        for o in c["occurrences"]:
            check = o["verdict"] + (f" ({o['reason']})" if o["reason"] else "")
            rows.append(f"| {cell(c['name'])} | {cell(c['primitive'])} | {cell(o['location'])} | {cell(o['model_line'])} | "
                        f"{cell(o['line'])} | {cell(check)} | `{cell(o['source'])}` |")
    return rows


REPORT_HEADER = ["| component | primitive | file | model line | file line | check | the real source line |", "|---|---|---|---|---|---|---|"]


def write_report(d, meta, done):
    """report.md: for every occurrence the line the model gave, the real file line and the check. The CBOM is not touched."""
    lines = [f"# Run {meta['run']}: occurrences checked against the source", "",
             "This report only reads the answer. The CBOM of this run is `response.txt` (the answer as pasted from the chat) and "
             "`cbom.json` (the same components, unchanged). In them, `line` counts from the first non-empty line of each file; "
             "the column *file line* converts it to the real line of the file.", "",
             f"Exact: {count(done['checked'], 'exact')}, shifted: {count(done['checked'], 'shifted')}, "
             f"unverified: {count(done['checked'], 'unverified')}.  JSON: {done['status']}"
             + (f" ({done['note']})" if done["note"] else "") + ".", ""]
    if done["malformed"]:
        lines += [f"{done['malformed']} entries of the list were not objects and are not shown.", ""]
    lines += REPORT_HEADER + report_rows(done["checked"])
    if done["partial_checked"]:
        lines += ["", "## Components recovered from the cut-off answer", "",
                  "The answer is not valid JSON as a whole, so the CBOM of this run is empty. The components below were complete before the "
                  "cut. They are also in `partial.json`. They are not counted in the totals above or in the summary.", ""]
        lines += REPORT_HEADER + report_rows(done["partial_checked"])
    (d / "report.md").write_text("\n".join(lines) + "\n")


def write_run(label, n, source, answer, message_hash, prompt_hash, input_hash, files):
    """Import one pasted answer. `answer` is the file's bytes: they are copied unchanged to response.txt."""
    d = run_dir(label, n)
    d.mkdir(parents=True, exist_ok=True)
    (d / "response.txt").write_bytes(answer)  # the model's answer, exactly as saved by the user
    text = answer.decode("utf-8", errors="replace")
    done = process_run(text, files)
    meta = {"run": n, "provider": "web chat", "model": label, "source_file": source.name,
            "date": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
            "answer_file_modified": datetime.datetime.fromtimestamp(source.stat().st_mtime, datetime.timezone.utc).isoformat(timespec="seconds"),
            "characters": len(text), "answer_sha256": sha256(answer),
            "message_sha256": message_hash, "prompt_sha256": prompt_hash, "input_sha256": input_hash,
            "parse": done["status"], "parse_note": done["note"]}
    (d / "meta.json").write_text(json.dumps(meta, indent=1) + "\n")
    (d / "verification.json").write_text(json.dumps(done["checked"], indent=1) + "\n")
    (d / "cbom.json").write_text(json.dumps(cyclonedx(done["items"], meta), indent=2) + "\n")
    if done["partial"]:  # complete components found before the answer was cut off; kept apart from the CBOM
        (d / "partial.json").write_text(json.dumps(cyclonedx(done["partial"], {**meta, "parse": "partial"}), indent=2) + "\n")
    write_report(d, meta, done)
    return meta, done


def load_run(label, n, files):
    """Re-read a finished run from disk."""
    d = run_dir(label, n)
    meta = json.loads((d / "meta.json").read_text())
    done = process_run((d / "response.txt").read_bytes().decode("utf-8", errors="replace"), files)
    return meta, done


def find_answers():
    """{label: {run number: file}} for every folder of the inbox that holds answer files."""
    found = {}
    if not INBOX.is_dir():
        return found
    for folder in sorted(p for p in INBOX.iterdir() if p.is_dir()):
        runs = {}
        for path in sorted(folder.glob("*.txt")):
            if path.name == "notes.txt":
                continue
            number = re.search(r"\d+", path.stem)
            if not number:
                raise Fail(f"{path}: the file name needs the run number, for example 1.txt")
            if int(number.group()) in runs:
                raise Fail(f"{folder}: two files for run {int(number.group())}")
            runs[int(number.group())] = path
        if runs:
            found[folder.name] = runs
    return found


def check_label(label, runs, files, message_hash, prompt_hash, input_hash):
    results = []
    notes_file = INBOX / label / "notes.txt"
    notes = notes_file.read_text(errors="replace") if notes_file.exists() else ""
    (RESULTS_ROOT / label).mkdir(parents=True, exist_ok=True)
    if notes:
        (RESULTS_ROOT / label / "notes.txt").write_text(notes)
    for n, source in sorted(runs.items()):
        answer = source.read_bytes()
        if not answer.strip():
            raise Fail(f"{source} is empty")
        d = run_dir(label, n)
        if (d / "meta.json").exists() and not FORCE:
            meta, done = load_run(label, n, files)
            if meta["prompt_sha256"] != prompt_hash or meta["input_sha256"] != input_hash:
                raise Fail(f"{d} was checked with a different prompt or input. Move the old results away, or set FORCE=1 to redo them.")
            if meta["answer_sha256"] != sha256(answer):
                raise Fail(f"{source} is not the answer that was imported for run {n}. Set FORCE=1 to import it again.")
            info(f"run {n}: already checked, kept (FORCE=1 to redo)")
        else:
            meta, done = write_run(label, n, source, answer, message_hash, prompt_hash, input_hash, files)
        paint = {"ok": green, "repaired": yellow}.get(done["status"], red)
        print(f"   {paint(OK if done['status'] != 'failed' else BAD)} run {n}: JSON {done['status']}  "
              f"{len(done['checked'])} components, {count(done['checked'], 'exact')} exact / "
              f"{count(done['checked'], 'shifted')} shifted / {count(done['checked'], 'unverified')} unverified occurrences")
        if done["status"] == "failed":
            warn(f"run {n}: the answer is not valid JSON; it may be cut off (see partial.json and report.md)")
        results.append({"n": n, "meta": meta, **done})
    return results, notes


# ----------------------------------------------------------------------------- summary
def location_set(result):
    """(file, line) of every verified occurrence of a run."""
    return {(o["location"], o["line"]) for c in result["checked"] for o in c["occurrences"] if o["verdict"] != "unverified"}


def jaccard(a, b):
    return len(a & b) / len(a | b) if a | b else 1.0


def write_summary(label, results, notes, prompt_hash, input_hash):
    ids = [r["n"] for r in results]
    lines = ["# LLM runs from a web chat", "",
             f"Label `{label}`, prompt SHA-256 `{prompt_hash[:16]}`, input SHA-256 `{input_hash[:16]}`, {len(results)} runs. "
             "The answers were pasted by hand from a chat: model settings, system prompt of the app and tools are those of the app "
             "and are not known to the script. See notes.txt if there is one.", "",
             "| run | JSON | components | occurrences exact | shifted | unverified | characters |", "|---|---|---|---|---|---|---|"]
    for r in results:
        lines.append(f"| {r['n']} | {r['status']} | {len(r['checked'])} | {count(r['checked'], 'exact')} | "
                     f"{count(r['checked'], 'shifted')} | {count(r['checked'], 'unverified')} | {r['meta']['characters']} |")
    if notes.strip():
        lines += ["", "## Notes of the person who ran the chat", "", "```", notes.rstrip(), "```"]

    valid = [r for r in results if r["status"] != "failed"]
    if valid:
        assets = {}
        for r in valid:
            for c in r["checked"]:
                entry = assets.setdefault(c["key"], {"names": set(), "runs": set()})
                entry["names"].add(str(c["name"]))
                if any(o["verdict"] != "unverified" for o in c["occurrences"]):
                    entry["runs"].add(r["n"])
        lines += ["", "## Assets across runs", "",
                  "An asset is the normalised name plus primitive. A run counts when it reported the asset with at least one verified occurrence.", "",
                  "| asset | primitive | " + " | ".join(f"run {i}" for i in ids) + " | runs |", "|---|---|" + "---|" * (len(ids) + 1)]
        for key, entry in sorted(assets.items(), key=lambda kv: (-len(kv[1]["runs"]), kv[0])):
            lines.append(f"| {' / '.join(sorted(entry['names']))} | {key.split('|')[1]} | "
                         + " | ".join("x" if i in entry["runs"] else "-" for i in ids) + f" | {len(entry['runs'])}/{len(valid)} |")

        places = {}
        for r in valid:
            for place in location_set(r):
                places.setdefault(place, set()).add(r["n"])
        lines += ["", "## Verified locations across runs", "",
                  "| location | " + " | ".join(f"run {i}" for i in ids) + " | runs |", "|---|" + "---|" * (len(ids) + 1)]
        for (file, line), found in sorted(places.items(), key=lambda kv: (-len(kv[1]), kv[0])):
            lines.append(f"| {file}:{line} | " + " | ".join("x" if i in found else "-" for i in ids) + f" | {len(found)}/{len(valid)} |")

        agreement = {k: sum(1 for found in places.values() if len(found) >= k) for k in range(1, len(valid) + 1)}
        lines += ["", "Locations found in at least k runs: " + ", ".join(f"k={k}: {v}" for k, v in agreement.items()) + ".  "
                  "(k=1 is the union of the runs, k=" + str(len(valid)) + " is the intersection.)"]
        pairs = [jaccard(location_set(a), location_set(b)) for i, a in enumerate(valid) for b in valid[i + 1:]]
        if pairs:
            lines.append(f"Mean pairwise Jaccard overlap of the location sets: {sum(pairs) / len(pairs):.2f} "
                         f"(min {min(pairs):.2f}, max {max(pairs):.2f}).")
    (RESULTS_ROOT / label / "summary.md").write_text("\n".join(lines) + "\n")
    (RESULTS_ROOT / label / "versions.txt").write_text("\n".join([
        f"label (app and model, as named by the user): {label}", f"prompt sha256: {prompt_hash}", f"input sha256: {input_hash}",
        f"message sha256 (what should have been pasted): {results[0]['meta']['message_sha256']}", f"runs: {len(results)}"]) + "\n")


def print_summary(label, results):
    print(f"\n   {dim('  run  JSON      components  exact  shifted  unverified')}")
    for r in results:
        paint, icon = {"ok": (green, OK), "repaired": (yellow, WARN)}.get(r["status"], (red, BAD))
        print(f"   {paint(icon)} {r['n']:<4} {r['status']:<9} {len(r['checked']):<11} {count(r['checked'], 'exact'):<6} "
              f"{count(r['checked'], 'shifted'):<8} {count(r['checked'], 'unverified')}")
    print(f"   {dim('results')}  {RESULTS_ROOT / label}/run-N/  and  summary.md")


def main():
    command = ARGS.command
    started = time.time()
    print(f"\n  {bold('CBOM experiments  ·  Vanetza  ·  LLM (web chat)')}")
    print(f"  {dim('target')}   {VANETZA_ROOT}")
    print(f"  {dim('scope')}    {', '.join(SCOPE)}  (tests excluded)")
    try:
        answers = find_answers() if command in ("all", "check") else {}
        steps = Steps((1 if command in ("all", "prepare") else 0) + len(answers))
        if command in ("all", "prepare"):
            steps.start("Message to paste")
            prepare()
        if command in ("all", "check"):
            if not answers:
                print(f"\n   {dim(DOT)} no answers in {INBOX}/<label>/N.txt yet")
            else:
                message, prompt_hash, input_hash, files, _ = build_message()
                for label, runs in answers.items():
                    steps.start(f"Checking {label}  ({len(runs)} runs)")
                    results, notes = check_label(label, runs, files, sha256(message), prompt_hash, input_hash)
                    write_summary(label, results, notes, prompt_hash, input_hash)
                    print_summary(label, results)
    except (Fail, OSError) as error:
        print(f"\n   {red(BAD)} {red('error:')} {error}", file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        print("\n   interrupted", file=sys.stderr)
        sys.exit(130)
    print(f"\n   {dim('total')}  {duration(time.time() - started)}\n")


if __name__ == "__main__":
    main()