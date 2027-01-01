"""Rebuilds bin/, dump/ and hermes.lock from src/ (CBOMatic test tooling, Apache-2.0).

Usage: python -I regenerate.py <folder with one sub-folder per compiler npm package>
The compilers (MIT) are not part of this repository; see README.md.
"""
import gzip
import hashlib
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
# bytecode version -> compiler package version
COMPILERS = {96: "0.17.0", 98: "250829098.0.19", 99: "260318099.0.9"}
SMALL = ["classes", "crypto", "decoy", "flow", "interop", "join", "libs", "metro", "metro2", "metroinline", "metrotraps", "mid", "switch", "traps", "values"]
# 96 rejects `class`.
SINCE = {"classes": 98}
# Also built without -O, as <name>-O0.
UNOPTIMISED = ["classes", "crypto", "interop", "join", "libs", "metro", "metro2", "metrotraps", "traps", "values"]
COMPILE = ["-emit-binary", "-O", "-g0"]
COMPILE_O0 = ["-emit-binary", "-O0", "-g0"]
DUMP = ["-b", "-dump-bytecode"]
LONG_COUNT = 66_000
# Lines of the `long` dump that are kept: the first of each of these.
EXTRACT = re.compile(r"\b(GetById|GetByIdShort|TryGetById|GetByIdLong|LoadConstString|LoadConstStringLongIndex)\b")


def long_source(version):
    """96 needs 66,000 property names; 98 and 99 give GetByIdLong from string literals already."""
    head = "function read(o, f) {\n"
    if version == 96:
        body = "".join("  f(o.p%05d);\n" % i for i in range(LONG_COUNT))
    else:
        body = "".join("  f('s%05d');\n" % i for i in range(LONG_COUNT)) + "  f(o.last);\n"
    return head + body + "}\nmodule.exports = read;\n"


def run(compiler, args, cwd):
    return subprocess.run([str(compiler), *args], cwd=cwd, check=True, capture_output=True).stdout


def compile_to(compiler, options, source, target):
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        # A relative source name, so that no path of this machine can reach the output.
        Path(tmp, source[0]).write_bytes(source[1])
        run(compiler, [*options, "-out", "out.hbc", source[0]], tmp)
        data = Path(tmp, "out.hbc").read_bytes()
    target.write_bytes(data)
    return data


def dump(compiler, data):
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, "in.hbc").write_bytes(data)
        text = run(compiler, [*DUMP, "in.hbc"], tmp)
    return text.replace(b"\r\n", b"\n")


def instructions(compiler, data):
    """(count, SHA-256) of all instructions with offset and raw operands: `-pretty=false` lines, functions separated
    by "F". The text of a double differs between C libraries and is replaced."""
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, "in.hbc").write_bytes(data)
        text = run(compiler, [*DUMP, "-pretty=false", "in.hbc"], tmp).decode("latin-1")
    lines, count = [], 0
    for line in text.replace("\r\n", "\n").split("\n"):
        if re.match(r"\w*<.*>\(\d+ params", line):
            lines.append("F")
        found = re.match(r"\[@ (\d+)\] (.*)$", line)
        if found:
            operands = re.sub(r"[^ ]+<Double>", "_<Double>", found.group(2).rstrip())
            lines.append(found.group(1) + " " + operands)
            count += 1
    return count, hashlib.sha256("".join(l + "\n" for l in lines).encode("latin-1")).hexdigest()


def extract(text):
    lines = text.split(b"\n")
    seen, kept = set(), []
    for line in lines:
        found = EXTRACT.search(line.decode("latin-1"))
        if found and found.group(1) not in seen:
            seen.add(found.group(1))
            kept.append(line)
    return b"\n".join(lines[:12] + [b"[extract: first use of each string opcode]"] + kept) + b"\n"


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main(compilers):
    lock = ["# Written by regenerate.py. HermesFixturesTest checks every line."]
    digests = ["# version file instructions sha256, from `-b -dump-bytecode -pretty=false` (see regenerate.py)."]
    for version, package in COMPILERS.items():
        compiler = compilers / package / "package" / "hermesc" / "win64-bin" / "hermesc.exe"
        about = run(compiler, ["--version"], compilers).decode()
        release = re.search(r"Hermes release version: (\S+)", about).group(1)
        assert "HBC bytecode version: %d" % version in about, about
        lock.append("compiler %d package=%s release=%s sha256=%s" % (version, package, release, sha256(compiler)))
        out = ROOT / "dump" / str(version)
        out.mkdir(parents=True, exist_ok=True)
        builds = [(name, name, COMPILE) for name in SMALL if version >= SINCE.get(name, 0)]
        builds += [(name, name + "-O0", COMPILE_O0) for name in UNOPTIMISED if version >= SINCE.get(name, 0)]
        for source, name, options in builds:
            js = (source + ".js", (ROOT / "src" / (source + ".js")).read_bytes())
            data = compile_to(compiler, options, js, ROOT / "bin" / str(version) / (name + ".hbc"))
            (out / (name + ".txt")).write_bytes(dump(compiler, data))
            digests.append("%d %s %d %s" % (version, name, *instructions(compiler, data)))
        packed = ROOT / "bin" / str(version) / "long.hbc.gz"
        data = compile_to(compiler, COMPILE, ("long.js", long_source(version).encode()), packed)
        packed.write_bytes(gzip.compress(data, 9, mtime=0))
        (out / "long.extract.txt").write_bytes(extract(dump(compiler, data)))
        digests.append("%d long %d %s" % (version, *instructions(compiler, data)))
    (ROOT / "instructions.txt").write_bytes(("\n".join(digests) + "\n").encode())
    lock.append("options compile %s" % " ".join(COMPILE))
    lock.append("options compile-O0 %s" % " ".join(COMPILE_O0))
    lock.append("options dump %s" % " ".join(DUMP))
    for path in sorted(ROOT.rglob("*"), key=lambda p: p.relative_to(ROOT).as_posix()):
        name = path.relative_to(ROOT).as_posix()
        if path.is_file() and name != "hermes.lock" and "__pycache__" not in name:
            lock.append("file %s %s" % (sha256(path), name))
    (ROOT / "hermes.lock").write_bytes(("\n".join(lock) + "\n").encode())


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())
