"""What reading the three libraries costs and finds in one app's bundle (board item H09, CBOMatic test tooling, Apache-2.0).

Usage: python -I measure.py --bundle <JavaScript bundle or APK> --libraries <Metro bundle> --compilers <folder>
       --host <APK> --work <new or empty folder> [--repeat N]
       and either --prepare-only, or --java <JDK> --cbomatic <unpacked jvm zip> --test-classes <analyzers' test classes>

A is the bundle alone, B the bundle with the `__d` modules of the Metro bundle added under new numbers, and one `__r` for
its start module. Both are compiled for bytecode 96, 98 and 99, put into a copy of the host APK, scanned three times with
the default heap, and read once by HbcMeasure (the test classes), which also tries four times the held budget. --repeat N
first makes the bundle of N copies of its own modules: a large bundle from our own data, for a rehearsal.

Writes <work>/numbers.md: numbers and CBOMatic's own note texts only. No code or string of a bundle is printed or written
there; the bundles, the APKs and the scan outputs stay in the work folder, to be deleted by whoever ran it.
"""
import argparse
import csv
import json
import os
import re
import statistics
import subprocess
import sys
import time
import zipfile
from pathlib import Path

COMPILERS = {96: "0.17.0", 98: "250829098.0.19", 99: "260318099.0.9"}
ENTRY = "assets/index.android.bundle"
HERMES_MAGIC = bytes.fromhex("c61fbc03c103191f")
SCANS = 3


class Stop(Exception):
    """A reason to stop, which holds nothing of a bundle."""


# ---- the bundle as JavaScript ------------------------------------------------------------------------------------------

TOKEN = re.compile(r"""
      (?P<space>\s+ | //[^\n]* | /\*.*?\*/)
    | (?P<string>"(?:[^"\\\n]|\\.)*" | '(?:[^'\\\n]|\\.)*')
    | (?P<word>(?:[^\W\d]|\$)(?:\w|\$|\u200c|\u200d)* )
    | (?P<number>\.?\d(?:[\w.]|(?<=[eE])[+-])*)
    | (?P<punct>\+\+ | -- | => | [{}()\[\],;.`/] | [^\s\w$"'`/{}()\[\],;.+\-=]+ | [=+\-])
""", re.VERBOSE | re.DOTALL)
REGEX = re.compile(r"/(?:[^/\\\[\n]|\\.|\[(?:[^\]\\\n]|\\.)*\])+/[a-z]*")
TEMPLATE = re.compile(r"(?:[^`\\$]|\\.|\$(?!\{))*(`|\$\{)", re.DOTALL)
# After these words a `/` starts a regular expression, and a `{` an object.
BEFORE_VALUE = {"return", "typeof", "instanceof", "in", "of", "new", "delete", "void", "throw", "case", "yield", "await"}
BEFORE_PARENTHESIS = {"if", "while", "for", "with"}
PAIR = {")": "(", "]": "[", "}": "{"}


class Module:
    def __init__(self, number, number_span, dependencies, dependencies_span, span):
        self.number, self.number_span = number, number_span
        self.dependencies, self.dependencies_span = dependencies, dependencies_span
        self.span = span


def integer(text):
    """`12`, or `1e3` as a minifier writes 1000."""
    if not re.fullmatch(r"\d+(e\d+)?", text):
        raise Stop("a module number is not a whole number")
    return int(float(text))


def module(text, start, end, commas):
    """`__d(factory, number, [dependencies] ...)`: its `(` is at `start`, its `)` at `end` and the commas between."""
    if len(commas) < 2:
        raise Stop("a __d call has fewer than three arguments")
    ends = commas[1:] + [end]

    def argument(i):
        a, b = commas[i - 1] + 1, ends[i - 1]
        raw = text[a:b]
        a += len(raw) - len(raw.lstrip())
        return (a, a + len(raw.strip())), raw.strip()

    number_span, number = argument(1)
    list_span, listed = argument(2)
    if not (listed.startswith("[") and listed.endswith("]")):
        raise Stop("the dependencies of a __d call are not a list")
    items = [item.strip() for item in listed[1:-1].split(",") if item.strip()]
    dependencies = [None if item == "null" else integer(item) for item in items]
    return Module(integer(number), number_span, dependencies, list_span, (start, end + 1))


def parse(text):
    """The `__d` modules and the numbers of the `__r` calls that are statements of the file itself."""
    modules, starts = [], []
    stack = []  # (opening character, what a `/` after its end means: True for a regular expression)
    call = None  # (name, start, position after `(`, commas) of an open __d or __r
    previous, before, regex_next = "", "", True
    position = 0
    while position < len(text):
        if text[position] == "/" and regex_next and text[position + 1:position + 2] not in ("/", "*"):
            found = REGEX.match(text, position)
            if found:
                position, before, previous, regex_next = found.end(), previous, "0", False
                continue
        found = TOKEN.match(text, position)
        if not found:
            raise Stop("the bundle cannot be read as JavaScript")
        position = found.end()
        kind, token = found.lastgroup, found.group()
        if kind == "space":
            continue
        regex = False
        if kind == "word":
            regex = token in BEFORE_VALUE and previous != "." or token in ("else", "do")
        elif token == "`" or token == "}" and stack and stack[-1][0] == "`":
            if token == "}":
                stack.pop()
            rest = TEMPLATE.match(text, position)
            if not rest:
                raise Stop("the bundle cannot be read as JavaScript")
            position = rest.end()
            if rest.group(1) == "${":
                stack.append(("`", False))
                regex = True
        elif token in "({[":
            if token == "(":
                if not stack and previous in ("__d", "__r") and before != ".":
                    call = (previous, found.start(), position, [])
                stack.append(("(", previous in BEFORE_PARENTHESIS and before != "."))
            elif token == "{":
                # A block, or an object where a value is expected.
                block = previous in ("", ")", ";", "{", "}", "=>") or previous not in BEFORE_VALUE and re.match(r"[\w$]", previous) is not None
                stack.append(("{", block))
            else:
                stack.append(("[", False))
            regex = True
        elif token in PAIR:
            if not stack or stack[-1][0] != PAIR[token]:
                raise Stop("the brackets of the bundle do not match")
            regex = stack.pop()[1]
            if token == ")" and not stack and call:
                name, start, first, commas = call
                if name == "__d":
                    modules.append(module(text, start, found.start(), commas))
                else:
                    starts.append(integer(text[first:commas[0] if commas else found.start()].strip()))
                call = None
        elif kind == "punct":
            if token == "," and call and len(stack) == 1:
                call[3].append(found.start())
            regex = token not in (".", "++", "--")
        before, previous, regex_next = previous, token, regex
    if stack:
        raise Stop("the brackets of the bundle do not match")
    return modules, starts


def numbers_of(modules, name):
    numbers = [m.number for m in modules]
    if not numbers:
        raise Stop(f"{name} has no __d module")
    if len(set(numbers)) != len(numbers):
        raise Stop(f"{name} has a module number twice")
    return set(numbers)


def join(bundle, libraries, copies=1):
    """The bundle, (text, module numbers), with the modules of the library bundle added [copies] times under new numbers,
    each with an `__r` for its start module. Gives (text, module numbers) again."""
    text, used = bundle
    added, starts = parse(libraries)
    own = numbers_of(added, "the library bundle")
    if not starts or starts[-1] not in own:
        raise Stop("the library bundle has no __r for one of its modules")
    if any(d is not None and d not in own for m in added for d in m.dependencies):
        raise Stop("a library module requires one that is not there")
    used = set(used)
    parts = []
    for copy in range(copies):
        offset = max(used) + 1
        new = {number: number + offset for number in own}
        if used & set(new.values()):
            raise Stop("module numbers clash")
        used |= set(new.values())
        chunk = []
        for m in added:
            start, end = m.span
            (a, b), (c, d) = m.number_span, m.dependencies_span
            dependencies = ",".join("null" if n is None else str(new[n]) for n in m.dependencies)
            chunk.append(f"\n;__d{libraries[start:a]}{new[m.number]}{libraries[b:c]}[{dependencies}]{libraries[d:end]};")
        chunk.append(f"\n__r({new[starts[-1]]});\n")
        parts.append("".join(chunk))
        # Read back one copy: the others differ from it in their numbers only.
        if copy == 0:
            written, _ = parse(parts[0])
            if len(written) != len(added) or numbers_of(written, "the result") != set(new.values()):
                raise Stop("the module count is not the sum")
    if len(used) != len(bundle[1]) + copies * len(added):
        raise Stop("the module count is not the sum")
    return text + "".join(parts), used


def bundle_of(text, name="the bundle"):
    return text, numbers_of(parse(text)[0], name)


# ---- files -------------------------------------------------------------------------------------------------------------

def read_bundle(path):
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as apk:
            if ENTRY not in apk.namelist():
                raise Stop(f"{path.name} has no {ENTRY}")
            data = apk.read(ENTRY)
    else:
        data = path.read_bytes()
    if data.startswith(HERMES_MAGIC):
        raise Stop(f"{path.name} is Hermes bytecode; JavaScript is needed")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise Stop(f"{path.name} is not UTF-8 text") from None


def put(host, bytecode, target):
    """A copy of the host APK with the bundle; the signing block of the host is not copied."""
    with zipfile.ZipFile(host) as source, zipfile.ZipFile(target, "w") as copy:
        for info in source.infolist():
            if info.filename != ENTRY:
                copy.writestr(info, source.read(info))
        copy.writestr(ENTRY, bytecode.read_bytes())


def run(command, what, work, log):
    """Runs a program. Its output can hold strings of a bundle: it goes to a file and is never printed."""
    with open(work / log, "wb") as out:
        done = subprocess.run([str(c) for c in command], cwd=work, stdout=out, stderr=subprocess.STDOUT)
    if done.returncode != 0:
        raise Stop(f"{what} failed with exit code {done.returncode}; its output is in {log} in the work folder")


# ---- measuring ---------------------------------------------------------------------------------------------------------

def scan(args, java, apk, name, work):
    times, heaps = [], []
    for n in range(1, SCANS + 1):
        out = work / f"scan-{name}-{n}"
        command = [java, "-Xmx512m", "--enable-native-access=ALL-UNNAMED", f"-Dcbomatic.home={args.cbomatic}",
                   "-cp", args.cbomatic / "lib" / "*", "dev.cbomatic.cli.MainKt", "scan", apk, "-o", out,
                   "--fail-on-coverage", "none"]
        start = time.monotonic()
        run(command, f"scan {n} of {name}", work, f"scan-{name}-{n}.txt")
        times.append(time.monotonic() - start)
        peak = re.search(r"memory: heap peak (\d+) MiB", (out / "internal" / "scan.log").read_text(encoding="utf-8", errors="replace"))
        if not peak:
            raise Stop(f"scan {n} of {name}: no heap peak in scan.log")
        heaps.append(int(peak.group(1)))
    summary = json.loads((out / "internal" / "summary.json").read_text(encoding="utf-8"))
    notes = [s["code"] + ": " + s["detail"] for s in summary["coverage"]["signals"] if s["code"].startswith("HERMES")]
    with open(out / "internal" / "findings.csv", encoding="utf-8-sig", newline="") as file:
        table = list(csv.reader(file))
    # The header, its rows, an empty line and the footnotes.
    head = next(i for i, row in enumerate(table) if row[:1] == ["bomRef"])
    end = next((i for i in range(head, len(table)) if not table[i]), len(table))
    rows, evidence = table[head + 1:end], table[head].index("Evidence")
    in_bundle = sum(1 for row in rows if ENTRY in row[evidence])
    return {"times": times, "heap": max(heaps), "notes": notes, "rows": len(rows), "in_bundle": in_bundle}


def steps(args, java, files, work):
    """HbcMeasure's lines, as {(file name, times the held budget): {key: number}}."""
    classpath = os.pathsep.join([str(args.test_classes), str(args.cbomatic / "lib" / "*")])
    run([java, "-Xmx2048m", "-cp", classpath, "dev.cbomatic.analyzers.hermes.HbcMeasure", *files], "HbcMeasure", work, "steps.txt")
    found = {}
    for line in (work / "steps.txt").read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("HbcMeasure "):
            _, name, *pairs = line.split()
            values = {key: int(value) for key, value in (pair.split("=") for pair in pairs)}
            found[name, values.pop("times")] = values
    if len(found) != 2 * len(files):
        raise Stop("HbcMeasure did not report every bundle")
    return found


def report(args, modules, scans, measured):
    lines = ["# Measured by measure.py", ""]
    lines += [f"Modules: A {modules['A']}, B {modules['B']}. Bundle copies: {args.repeat}. Scans of each: {SCANS}.", ""]
    lines += ["| File | Median s | All s | Heap MiB | HERMES notes | Finding rows (in the bundle) |", "|---|---|---|---|---|---|"]
    for name, s in scans.items():
        all_times = ", ".join(f"{t:.1f}" for t in s["times"])
        lines.append(f"| {name} | {statistics.median(s['times']):.1f} | {all_times} | {s['heap']} | {len(s['notes'])} | {s['rows']} ({s['in_bundle']}) |")
    lines += ["", "## HERMES notes", ""]
    lines += [f"- {name}: {note}" for name, s in scans.items() for note in s["notes"]] or ["None."]
    for (name, times), values in sorted(measured.items()):
        lines += ["", f"## HbcMeasure {name}, held budget x{times}", "", "| Number | Value | Limit | Share |", "|---|---|---|---|"]
        for key, value in values.items():
            if key.startswith("limit_"):
                continue
            limit = values.get("limit_" + key)
            share = f"{100 * value / limit:.1f}%" if limit else ""
            lines.append(f"| {key} | {value} | {limit or ''} | {share} |")
    return "\n".join(lines) + "\n"


def arguments(argv):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    for name in ("bundle", "libraries", "compilers", "host", "work"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("java", "cbomatic", "test-classes"):
        parser.add_argument("--" + name, type=Path)
    parser.add_argument("--repeat", type=int, default=1)
    parser.add_argument("--prepare-only", action="store_true")
    return parser.parse_args(argv)


def measure(args):
    suffix = ".exe" if os.name == "nt" else ""
    platform = {"win32": "win64-bin", "darwin": "osx-bin"}.get(sys.platform, "linux64-bin")
    compilers = {v: args.compilers / p / "package" / "hermesc" / platform / ("hermesc" + suffix) for v, p in COMPILERS.items()}
    needed = [args.bundle, args.libraries, args.host, *compilers.values()]
    for path in needed:
        if not path.is_file():
            raise Stop(f"no such file: {path}")
    java = None
    if not args.prepare_only:
        if not (args.java and args.cbomatic and args.test_classes):
            raise Stop("--java, --cbomatic and --test-classes are needed without --prepare-only")
        args.cbomatic, args.test_classes = args.cbomatic.resolve(), args.test_classes.resolve()
        java = args.java.resolve() / "bin" / ("java" + suffix)
        for path in (java, args.test_classes / "dev/cbomatic/analyzers/hermes/HbcMeasure.class"):
            if not path.is_file():
                raise Stop(f"no such file: {path}")
        if not (args.cbomatic / "lib").is_dir():
            raise Stop(f"no lib folder in {args.cbomatic}")
    if args.repeat < 1:
        raise Stop("--repeat is at least 1")
    work = args.work.resolve()
    if work.exists() and (not work.is_dir() or any(work.iterdir())):
        raise Stop("the work folder must be new or empty")

    libraries = read_bundle(args.libraries)
    text = read_bundle(args.bundle)
    first = bundle_of(text)
    alone = join(first, text, args.repeat - 1) if args.repeat > 1 else first
    with_libraries = join(alone, libraries)
    modules = {"A": len(alone[1]), "B": len(with_libraries[1])}
    print(f"modules: A {modules['A']}, B {modules['B']}")

    work.mkdir(parents=True, exist_ok=True)
    apks, files = {}, []
    for variant, (text, _) in (("A", alone), ("B", with_libraries)):
        (work / f"{variant}.js").write_bytes(text.encode("utf-8"))
        for version, compiler in compilers.items():
            name = f"{variant}-{version}"
            run([compiler.resolve(), "-emit-binary", "-O", "-g0", "-out", f"{name}.hbc", f"{variant}.js"],
                f"compiling {name}", work, f"hermesc-{name}.txt")
            put(args.host.resolve(), work / f"{name}.hbc", work / f"{name}.apk")
            apks[name] = work / f"{name}.apk"
            files.append(work / f"{name}.hbc")
            print(f"{name}: {(work / (name + '.hbc')).stat().st_size} bytes of bytecode")
    if args.prepare_only:
        return
    scans = {}
    for name, apk in apks.items():
        scans[name] = scan(args, java, apk, name, work)
        print(f"scanned {name}")
    text = report(args, modules, scans, steps(args, java, files, work))
    (work / "numbers.md").write_bytes(text.encode("utf-8"))
    print(f"written: {work / 'numbers.md'}")


def main(argv):
    try:
        measure(arguments(argv))
    except Stop as stop:
        sys.exit(f"stopped: {stop}")
    except (OSError, zipfile.BadZipFile, KeyError, ValueError, IndexError, StopIteration) as error:
        # The kind of error only: its text can quote a file.
        sys.exit(f"stopped: {type(error).__name__}")


if __name__ == "__main__":
    main(sys.argv[1:])
