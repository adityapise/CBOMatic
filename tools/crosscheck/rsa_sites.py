"""Second reader: RSA call sites of an APK, from dexdump text. It shares no code with the scanner.

python -I rsa_sites.py APK [-o sites.json] [--dexdump PATH]

A name or size is given only when every path to the call gives the same constant inside the same method.
"""
import argparse
import json
import os
import pathlib
import re
import struct
import subprocess
import sys
import tempfile
import zipfile

HEADER = re.compile(r"\|\[[0-9a-f]+\] ([^:]+):(\(.*)$")
PAYLOAD = re.compile(r"^([0-9a-f]+): .*\|([0-9a-f]+): (?:packed|sparse)-switch-data")
INSN = re.compile(r"\|([0-9a-f]{4,}): (\S+) ?(.*)$")
TARGET = re.compile(r"([0-9a-f]{4,}) // [+-]")
HANDLER = re.compile(r"-> 0x([0-9a-f]+)")
STRING = re.compile(r'^v\d+, "(.*)" // string@')
NUMBER = re.compile(r"#(?:int|long) (-?\d+)")
CALL = re.compile(r"^\{([^}]*)\}, (\[*L[^;]+;)\.([^:]+):(\S+)")
ENGINES = ("KeyPairGenerator", "KeyFactory", "Cipher", "Signature")
RSA_SPECS = ("RSAPublicKeySpec", "RSAPrivateKeySpec", "RSAPrivateCrtKeySpec", "RSAKeyGenParameterSpec")
KEY_TYPE = re.compile(r"L(?:java|javax|android)/[\w/]*?/((?:RSA\w*(?:Key|KeySpec))|X509EncodedKeySpec|"
                      r"PKCS8EncodedKeySpec|PublicKey|PrivateKey);")
MODES = {1: "encrypt", 2: "decrypt", 3: "wrap", 4: "unwrap"}
NO_WRITE = ("if-", "goto", "return", "invoke", "throw", "monitor", "nop", "fill-array", "packed-switch",
            "sparse-switch", "check-cast", "iput", "sput", "aput", "filled-new-array")


def is_rsa(name):
    return name is not None and ("RSA" in name.upper() or name.startswith("1.2.840.113549.1.1."))


def registers(text):
    if ".." in text:
        first, last = (int(x) for x in re.findall(r"\d+", text)[:2])
        return [f"v{n}" for n in range(first, last + 1)]
    return re.findall(r"v\d+", text)


def step(state, insn, last_call):
    """The registers after one instruction. Values: ("s", text), ("i", number), ("o", object id)."""
    addr, op, rest = insn
    regs = registers(rest.split(",")[0]) if rest else []
    new = dict(state)
    if op.startswith("invoke"):
        call = CALL.match(rest)
        if call:
            args, owner, method = registers(call[1]), call[2], call[3]
            short = owner[:-1].split("/")[-1]
            if method == "<init>" and short == "RSAKeyGenParameterSpec" and len(args) > 1:
                new[args[0]] = ("spec", state.get(args[1]))
            elif method == "setKeySize" and owner.endswith("$Builder;") and len(args) > 1:
                new[args[0]] = ("spec", state.get(args[1]))
        return new
    if op.startswith(NO_WRITE) or not regs:
        return new
    reg, value = regs[0], None
    if op.startswith("const-string"):
        text = STRING.match(rest)
        value = ("s", text[1]) if text else None
    elif op.startswith("const") and not op.startswith("const-"):
        number = NUMBER.search(rest)
        value = ("i", int(number[1])) if number else None
    elif op.startswith("move-result"):
        value = last_call(state) if op == "move-result-object" else None
    elif op.startswith("move") and op != "move-exception":
        value = state.get(registers(rest)[1])
    elif op == "new-instance":
        value = ("o", addr)
    new[reg] = value
    if "wide" in op or "long" in op or "double" in op:
        new.pop(f"v{int(reg[1:]) + 1}", None)
    if value is None:
        del new[reg]
    return new


def result_of(previous, state):
    """What move-result-object receives after the call `previous`."""
    addr, op, rest = previous
    call = CALL.match(rest) if op.startswith("invoke") else None
    if not call:
        return None
    args, owner, method, proto = registers(call[1]), call[2], call[3], call[4]
    if method == "getInstance" and owner[:-1].split("/")[-1] in ENGINES:
        return ("o", addr)
    if owner.endswith("$Builder;") and args:
        if proto.endswith(owner) or method == "build":
            return state.get(args[0])
    return None


def switch_targets(data, offset):
    """The case targets of the switch payload at this file offset, relative to the switch instruction.

    dexdump does not print them, so they are read from the DEX bytes.
    """
    kind, size = struct.unpack_from("<HH", data, offset)
    start = offset + (8 if kind == 0x0100 else 4 + 4 * size)
    return struct.unpack_from(f"<{size}i", data, start)


def flow(insns, handlers, cases):
    """For each instruction, the registers that hold one known value on every path to it."""
    index = {addr: n for n, (addr, _, _) in enumerate(insns)}
    before = [None] * len(insns)
    todo = []

    def arrive(n, state):
        if n >= len(insns):
            return
        joined = state if before[n] is None else {k: v for k, v in before[n].items() if state.get(k) == v}
        if joined != before[n]:
            before[n] = joined
            todo.append(n)

    arrive(0, {})
    for handler in handlers:
        if handler in index:
            arrive(index[handler], {})
    while todo:
        n = todo.pop()
        addr, op, rest = insns[n]
        previous = insns[n - 1] if n else (0, "nop", "")
        after = step(before[n], insns[n], lambda s: result_of(previous, s))
        if op.startswith(("goto", "if-")):
            target = TARGET.search(rest)
            if target and int(target[1], 16) in index:
                arrive(index[int(target[1], 16)], after)
        for case in cases.get(addr, ()):
            if case in index:
                arrive(index[case], after)
        if not op.startswith(("goto", "return", "throw")):
            arrive(n + 1, after)
    return [state or {} for state in before]


def method_rows(dex, symbol, insns, handlers, cases):
    states = flow(insns, handlers, cases)
    rows, objects, keys = [], {}, set()

    def row(addr, api, name):
        rows.append({"dex": dex, "symbol": symbol, "offset": addr, "api": api, "name": name,
                     "sizes": [], "modes": []})
        return rows[-1]

    for n, (addr, op, rest) in enumerate(insns):
        keys.update(KEY_TYPE.findall(rest))
        call = CALL.match(rest) if op.startswith("invoke") else None
        if not call:
            continue
        state = states[n]
        args, owner, method, proto = registers(call[1]), call[2], call[3], call[4]
        package, _, short = owner[1:-1].rpartition("/")
        jca = package.startswith(("java/security", "javax/crypto"))

        def value(position, kind):
            found = state.get(args[position]) if len(args) > position else None
            return found[1] if found and found[0] == kind else None

        receiver = objects.get(value(0, "o")) if args else None
        if jca and short in ENGINES and method == "getInstance" and op.startswith("invoke-static"):
            if proto.startswith("(Ljava/lang/String;"):
                name = value(0, "s")
                objects[addr] = row(addr, short + ".getInstance", name)
        elif jca and short in RSA_SPECS and method == "<init>":
            found = row(addr, short + ".<init>", "RSA")
            if short == "RSAKeyGenParameterSpec":
                found["sizes"].append(value(1, "i"))
        elif short == "KeyPairGenerator" and method == "initialize":
            if proto.startswith("(I"):
                size = value(1, "i")
            else:
                spec = state.get(args[1]) if len(args) > 1 else None
                size = spec[1][1] if spec and spec[0] == "spec" and spec[1] and spec[1][0] == "i" else None
            target = receiver or row(addr, "KeyPairGenerator.initialize", None)
            target["sizes"].append(size)
        elif receiver and short == "Cipher" and method == "init":
            receiver["modes"].append(MODES.get(value(1, "i"), "unknown"))
        elif receiver and short == "Signature" and method in ("initSign", "initVerify"):
            receiver["modes"].append(method[4:].lower())
    for found in rows:
        found["keys"] = sorted(keys)
    # A name that is a known constant of another algorithm is not of interest.
    return [r for r in rows if r["name"] is None or is_rsa(r["name"])]


def parse(lines, dex, data=b""):
    """Rows of one dexdump -d text; data is the DEX file it was made from."""
    symbol, insns, handlers, payloads = None, [], [], {}

    def flush():
        if symbol and any(op.startswith("invoke") for _, op, _ in insns):
            cases = {}
            for addr, op, rest in insns:
                if op in ("packed-switch", "sparse-switch"):
                    payload = payloads.get(int(rest.split(",")[1].split()[0], 16))
                    if payload is not None:
                        cases[addr] = [addr + t for t in switch_targets(data, payload)]
            yield from method_rows(dex, symbol, insns, handlers, cases)

    for line in (part for text in lines for part in text.split("\n")):
        header = HEADER.search(line)
        if header:
            yield from flush()
            owner, _, method = header[1].rpartition(".")
            symbol = f"L{owner.replace('.', '/')};->{method}{header[2].strip()}"
            insns, handlers, payloads = [], [], {}
            continue
        payload = PAYLOAD.search(line)
        if payload:
            payloads[int(payload[2], 16)] = int(payload[1], 16)
        insn = INSN.search(line)
        if insn:
            insns.append((int(insn[1], 16), insn[2], insn[3].rstrip()))
            continue
        handler = HANDLER.search(line)
        if handler:
            handlers.append(int(handler[1], 16))
    yield from flush()


def find_dexdump():
    home = os.environ.get("ANDROID_HOME") or os.path.join(os.environ.get("LOCALAPPDATA", ""), "Android", "Sdk")
    root = pathlib.Path(home) / "build-tools"
    folders = sorted(root.iterdir(), key=lambda p: [int(x) for x in re.findall(r"\d+", p.name)]) if root.is_dir() else []
    for folder in reversed(folders):
        for name in ("dexdump", "dexdump.exe"):
            if (folder / name).is_file():
                return str(folder / name)
    sys.exit("dexdump not found; set ANDROID_HOME or give --dexdump")


def read_apk(apk, dexdump):
    rows = []
    with zipfile.ZipFile(apk) as z, tempfile.TemporaryDirectory() as tmp:
        names = [n for n in z.namelist() if re.fullmatch(r"classes\d*\.dex", n)]
        for name in sorted(names, key=lambda n: int(n[7:-4] or 1)):
            path, data = os.path.join(tmp, name), z.read(name)
            with open(path, "wb") as out:
                out.write(data)
            process = subprocess.Popen([dexdump, "-d", path], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                       encoding="utf-8", errors="replace")
            rows.extend(parse(process.stdout, name, data))
            if process.wait() != 0:
                sys.exit(f"dexdump failed on {name}")
    return sorted(rows, key=lambda r: (r["dex"], r["symbol"], r["offset"]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("apk")
    parser.add_argument("-o", "--output")
    parser.add_argument("--dexdump")
    args = parser.parse_args()
    text = json.dumps(read_apk(args.apk, args.dexdump or find_dexdump()), indent=1) + "\n"
    if args.output:
        pathlib.Path(args.output).write_text(text, encoding="utf-8", newline="\n")
    else:
        sys.stdout.write(text)


if __name__ == "__main__":
    main()
