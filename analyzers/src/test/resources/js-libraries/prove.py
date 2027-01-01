"""Proves the string groups of js-markers.yaml against the real npm packages (CBOMatic test tooling, Apache-2.0).

Usage: python -I prove.py <folder with the .tgz files> <folder with the compiler packages> <new, empty work folder>
                        [folder with unpacked packages, <name>-<version>/package/...] [out folder of metro/build.sh]

Each package file is wrapped in a Metro module (`__d(...)`, relative `require` through `dependencyMap`) and compiled
with the pinned Hermes compilers. Nothing of a package is run. The packages and the compiled files are not committed;
results.txt is. `<work folder>/out/<version>/<case>.hbc` holds the compiled files. The groups and markers are read
from js-markers.yaml. Ends with code 1 if a case names other libraries than it should. Windows only (hermesc.exe).
"""
import gzip
import hashlib
import json
import posixpath
import re
import struct
import subprocess
import sys
import tarfile
from pathlib import Path

PACKAGES = {
    "crypto-js-3.3.0.tgz": "41d881d2a486b81a36279a33805a4079725b6c108feeb89299e3916bb6cad171",
    "crypto-js-4.1.1.tgz": "5d2c25d13c85b4687f39a4546e2295fe58d549a5b6b3c802327864f61d588f99",
    "crypto-js-4.2.0.tgz": "2d288a658b3eae000d7fadfdfdf5fe2bec3952cb19212360db8c7686c2b6ce09",
    "jsencrypt-3.2.1.tgz": "9884929f40dcfec9c09f3fda9911784b4ab19c6d80a2fd679f82c0aa350d5205",
    "jsencrypt-3.3.2.tgz": "d5007b012477efc558af8d79e9d11bf91c8f91ecb41082a5af4f879792c44342",
    "jsencrypt-3.5.4.tgz": "320eb9cf1dc1b58da2371b26110b9e85cb82b3ff7318c42851e04922465de96b",
    "node-forge-1.3.1.tgz": "77de03720cd00fafdbcda47e3e995a1f548f2e9028d11a98b0d9bef37ec2ad85",
    "node-forge-1.3.3.tgz": "deaaed255353a7e4721247bf4d62ae1d46fd920cf48c4de966222062e4c63255",
    "node-forge-1.4.0.tgz": "bf9d7ca0d774235354697bd4b5e642af6505e7ce2066762c3b855138cf870820",
    "node-forge-1.4.2.tgz": "2a1307974013e802032149b472fca74d492572251b51b995f5f09d19725c5e10",
    "node-forge-1.4.3.tgz": "0a872d932911012524495ab07dbf49351bd8ac23f12ea4766dc400f29ffc3356",
    "node-forge-1.4.4.tgz": "937c17038c0a56146b282bbd8e0790579f454718b27251ce34ba0832b6bec273",
    "node-forge-1.4.5.tgz": "ffd1a5bb495774d88599c229b8d8b535f52a37cf432b0d54993d97c3c1ad3fc7",
    "node-forge-1.5.0.tgz": "997b9463806a88f3f494e9fabe9a304e7271c93a7db1dde63ab5795abf545105",
    "node-forge-1.6.0.tgz": "b60fb5722f60fa06e511cc7f127e66a589eb993c998b4204e248cfbf1830842e",
    "tweetnacl-0.14.5.tgz": "6cea33d67a9bd83f8bd250655c78a2c89ea912bcc6be91c8e65807ce69cfdfd6",
    "tweetnacl-1.0.3.tgz": "5f8dc49cb4483e206ba3ebb22abbccfc0218c59b60fc78cce24197ced5b9e102",
}
COMPILERS = {96: "0.17.0", 98: "250829098.0.19", 99: "260318099.0.9"}
CRYPTO_JS, FORGE, JSENCRYPT = "crypto-js-4.2.0.tgz", "node-forge-1.4.0.tgz", "jsencrypt-3.5.4.tgz"
# case -> (.tgz file or unpacked folder, entry files (what they require comes with them), libraries it must name)
CASES = {
    "crypto-js": (CRYPTO_JS, ["index.js"], "crypto-js"),
    "crypto-js-aes": (CRYPTO_JS, ["aes.js"], "crypto-js"),
    "crypto-js-sha256": (CRYPTO_JS, ["sha256.js"], "crypto-js"),
    "crypto-js-one-file": (CRYPTO_JS, ["crypto-js.js"], "crypto-js"),
    "node-forge": (FORGE, ["lib/index.js"], "node-forge"),
    "node-forge-aes": (FORGE, ["lib/aes.js"], "node-forge"),
    "node-forge-sha256": (FORGE, ["lib/sha256.js"], "node-forge"),
    "node-forge-sha512": (FORGE, ["lib/sha512.js"], "node-forge"),
    "node-forge-md5": (FORGE, ["lib/md5.js"], "node-forge"),
    "node-forge-min": (FORGE, ["dist/forge.min.js"], "node-forge"),
    # 3.5.4: what Metro takes ("browser" field), ES modules; "main" without package exports; the development build.
    "jsencrypt": (JSENCRYPT, ["lib/index.js"], "jsencrypt"),
    "jsencrypt-min": (JSENCRYPT, ["bin/jsencrypt.min.js"], "jsencrypt"),
    "jsencrypt-dev-build": (JSENCRYPT, ["bin/jsencrypt.js"], "jsencrypt"),
    # 3.2.1 has no "browser" field: "main" is the development build, every module in an eval string.
    "jsencrypt-3.2.1": ("jsencrypt-3.2.1.tgz", ["bin/jsencrypt.js"], "jsencrypt"),
    "jsencrypt-3.2.1-min": ("jsencrypt-3.2.1.tgz", ["bin/jsencrypt.min.js"], "jsencrypt"),
    "jsencrypt-3.2.1-lib": ("jsencrypt-3.2.1.tgz", ["lib/index.js"], "jsencrypt"),
    "jsencrypt-3.3.2": ("jsencrypt-3.3.2.tgz", ["lib/index.js"], "jsencrypt"),
    "tweetnacl-0.14.5": ("tweetnacl-0.14.5.tgz", ["nacl-fast.js"], "tweetnacl"),
    "tweetnacl-0.14.5-min": ("tweetnacl-0.14.5.tgz", ["nacl-fast.min.js"], "tweetnacl"),
    "tweetnacl-1.0.3": ("tweetnacl-1.0.3.tgz", ["nacl-fast.js"], "tweetnacl"),
    "tweetnacl-1.0.3-slow": ("tweetnacl-1.0.3.tgz", ["nacl.js"], "tweetnacl"),
    # jsrsasign embeds crypto-js.
    "jsrsasign-10.8.6": ("jsrsasign-10.8.6", ["lib/jsrsasign.js"], "crypto-js,jsrsasign"),
    "elliptic-6.5.4": ("elliptic-6.5.4", ["lib/elliptic.js"], ""),
    "bcryptjs-2.4.3": ("bcryptjs-2.4.3", ["index.js"], ""),
    "js-sha256-0.9.0": ("js-sha256-0.9.0", ["src/sha256.js"], ""),
}
# The packages whose calls are followed, as folders of the bundles.
LIBRARIES = [name[:-len(".tgz")] for name in PACKAGES if not name.startswith("tweetnacl")]
# case -> (files of app/, name in `require` -> file of a package, change to one file: (path, text there, new text), with None for its end).
# A call that is to be found has "T<number>|<library>|<names>" as its last argument, one that is not "N<number>|<why>".
CJ, NF = "crypto-js-4.2.0/", "node-forge-1.4.0/"
JE = "jsencrypt-3.5.4/"
FULL = {"crypto-js": CJ + "index.js", "crypto-js/": CJ, "node-forge": NF + "lib/index.js", "jsencrypt": JE + "lib/index.js"}
OWN_AES = "\nmodule.exports = { AES: { encrypt: function (m) { return m; } } };\n"
APPS = {
    # What HbcCallRules says about each call is in HbcCallRulesTest.
    "app-rules": (["rules.js"], FULL, None),
    "app-lookalikes": (["lookalikes.js"], FULL, None),
    "app-patched": (["patched.js"], FULL, None),
    "app-changed-library": (["changed-library.js"], {"crypto-js": CJ + "crypto-js.js"}, (CJ + "crypto-js.js", None, OWN_AES)),
    # Copies with one other default: the same names, but other values.
    "app-changed-rounds": (["changed-library.js"], {"crypto-js": CJ + "crypto-js.js"},
                           (CJ + "crypto-js.js", "iterations: 250000", "iterations: 1000")),
    "app-changed-mode": (["changed-mode.js"], FULL, (CJ + "cipher-core.js", "mode: CBC,", "mode: C_lib.BlockCipherMode,")),
    "app-changed-forge": (["changed-forge.js"], FULL, (NF + "lib/rsa.js", "bits || 2048", "bits || 1024")),
}
# Every version with the same calls, in the files that Metro can take.
for lib in LIBRARIES:
    if lib.startswith("crypto-js"):
        APPS["app-" + lib] = (["crypto-js.js", "crypto-js-deep.js"], {"crypto-js": lib + "/index.js", "crypto-js/": lib + "/"}, None)
        APPS["app-%s-one-file" % lib] = (["crypto-js.js"], {"crypto-js": lib + "/crypto-js.js"}, None)
    elif lib.startswith("node-forge"):
        APPS["app-" + lib] = (["node-forge.js"], {"node-forge": lib + "/lib/index.js"}, None)
        APPS["app-%s-one-file" % lib] = (["node-forge.js"], {"node-forge": lib + "/dist/forge.min.js"}, None)
    else:
        if lib != "jsencrypt-3.2.1":
            APPS["app-" + lib] = (["jsencrypt.js", "jsencrypt-named.js"], {"jsencrypt": lib + "/lib/index.js"}, None)
        APPS["app-%s-min" % lib] = (["jsencrypt.js"], {"jsencrypt": lib + "/bin/jsencrypt.min.js"}, None)
        if lib != "jsencrypt-3.5.4":
            APPS["app-%s-dev-build" % lib] = (["jsencrypt.js"], {"jsencrypt": lib + "/bin/jsencrypt.js"}, None)
# The same with what we take Babel's inline requires to do, see inline(). An imitation: no Metro made these.
INLINE = {
    "app-inline-crypto-js": "app-crypto-js-4.2.0", "app-inline-node-forge": "app-node-forge-1.4.0",
    "app-inline-jsencrypt": "app-jsencrypt-3.5.4", "app-inline-lookalikes": "app-lookalikes",
}
# `"browser": {"crypto": false}` in package.json: Metro puts an empty module there.
BARE = {"interop": "interop.js", "wildcard": "wildcard.js", "async": "async.js", "crypto": "empty.js", "buffer": "empty.js"}


def library_files(lib, files):
    """The files of a library that an app can require: what they are made of goes into library-files.txt."""
    if lib.startswith("crypto-js"):
        return sorted(p for p in files if p.startswith(lib + "/"))
    wanted = {"node-forge": ["lib/index.js", "dist/forge.min.js", "dist/forge.all.min.js"],
              "jsencrypt": ["lib/index.js", "bin/jsencrypt.min.js", "bin/jsencrypt.js"]}[lib[:lib.rindex("-")]]
    if lib == "jsencrypt-3.2.1":  # Without a "browser" field, Metro never takes lib/.
        wanted = wanted[1:]
    return [lib + "/" + p for p in wanted]


ROOT = Path(__file__).resolve().parent
YAML = ROOT.parents[4] / "engine/src/main/resources/cbomatic/knowledge/js-markers.yaml"
REQUIRE = re.compile(r"""\brequire\(\s*(['"])(\.[^'"\n]*)\1\s*\)""")
ANY_REQUIRE = re.compile(r"""\brequire\(\s*(['"])([^'"\n]*)\1\s*\)""")


def knowledge():
    """library -> (markers, groups) of js-markers.yaml: one flow mapping per line, lists written as in JSON."""
    found = {}
    for line in YAML.read_text(encoding="utf-8").splitlines():
        if line.startswith("- {"):
            markers = json.loads(re.search(r"markers: (\[[^\]]*\])", line).group(1))
            groups = re.search(r"strings: (\[\[.*?\]\])", line)
            found[re.search(r"library: ([\w-]+)", line).group(1)] = (markers, json.loads(groups.group(1)) if groups else [])
    return found


def unpacked(folder):
    """(path -> source of the .js files, SHA-256 over their names and bytes) of <folder>/package."""
    root = folder / "package"
    files, digest = {}, hashlib.sha256()
    for path in sorted(root.rglob("*.js"), key=lambda p: p.relative_to(root).as_posix()):
        if path.is_file() and not path.is_symlink():
            data = path.read_bytes()
            name = path.relative_to(root).as_posix()
            digest.update(("%s %d\n" % (name, len(data))).encode() + data)
            files[name] = data.decode("utf-8", "replace")
    return files, digest.hexdigest()


def javascript(archive):
    """Path inside `package/` -> source, of the .js files. Read into memory: no member is written to disk."""
    with tarfile.open(archive) as tar:
        return {
            m.name[len("package/"):]: tar.extractfile(m).read().decode("utf-8")
            for m in tar.getmembers()
            if m.isfile() and m.name.startswith("package/") and m.name.endswith(".js")
        }


def commonjs(source):
    """The `import` and `export` forms that jsencrypt's lib/ uses, written as Metro's transform would."""
    exported = []

    def imported(found):
        names = [n.strip() for n in found.group(1).split(",") if n.strip()]
        module = 'require("%s")' % found.group(3)
        return " ".join("var %s = %s.%s;" % (n, module, n) for n in names)

    def declared(found):
        exported.append(found.group(2))
        return found.group(1) + " " + found.group(2)

    source = re.sub(r"""^import \{([^}]*)\} from (['"])([^'"]+)\2;""", imported, source, flags=re.M)
    source = re.sub(r"""^import (\w+) from (['"][^'"]+['"]);""", r"var \1 = require(\2);", source, flags=re.M)
    source = re.sub(r"^export \{([^}]*)\};", lambda f: " ".join(
        "exports.%s = %s;" % (n.strip(), n.strip()) for n in f.group(1).split(",") if n.strip()), source, flags=re.M)
    source = re.sub(r"^export default (\w+);", r"exports.default = \1;", source, flags=re.M)
    source = re.sub(r"^export (function|var) (\w+)", declared, source, flags=re.M)
    return source + "".join("\nexports.%s = %s;" % (n, n) for n in exported)


# lib/index.js of jsencrypt as Babel writes it.
JSENCRYPT_INDEX = """Object.defineProperty(exports, "__esModule", { value: true });
Object.defineProperty(exports, "JSEncrypt", { enumerable: true, get: function () { return _JSEncrypt.JSEncrypt; } });
exports.default = void 0;
var _JSEncrypt = require("./JSEncrypt");
var _default = exports.default = _JSEncrypt.JSEncrypt;
"""


def app_files(sources, apps, change):
    """(path -> source of the packages, helpers and app modules, paths of the app modules)."""
    files = {}
    for lib in LIBRARIES:
        files.update({lib + "/" + path: source for path, source in sources[lib + ".tgz"].items()})
        if lib.startswith("jsencrypt"):
            files[lib + "/lib/index.js"] = JSENCRYPT_INDEX
    files["empty.js"] = ""
    if change:
        path, old, new = change
        assert old is None or files[path].count(old) > 0, change
        files[path] = files[path] + new if old is None else files[path].replace(old, new)
    entries = []
    for app in ["helpers.js"] + apps:
        parts = re.split(r"^//// (\S+)\n", (ROOT / "app" / app).read_text(encoding="utf-8"), flags=re.M)
        for name, source in zip(parts[1::2], parts[2::2]):
            # Two files may have a module of the same name.
            path = name if app == "helpers.js" else "app/" + name
            if path in files:
                path = "app/%s-%s" % (app[:-3], name)
            if source.startswith("FORK OF "):
                source = re.sub(r"""(\brequire\(")\./""", r"\1crypto-js/", files[source.split()[2].replace("crypto-js/", CJ)])
                source = source.replace('require("crypto-js/core")', 'require("app/own-core")')
            files[path] = source
            if app != "helpers.js":
                entries.append(path)
    return files, entries


TOKEN = re.compile(r"""//[^\n]*|/\*.*?\*/|'(?:\\.|[^'\\\n])*'|"(?:\\.|[^"\\\n])*"|/(?![/*])(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\[\n])+/[gim]*(?=\s*[.,;)])|[A-Za-z_$][\w$]*|.""", re.S)


def inline(source):
    """Our imitation of Babel's inline requires (React Native's default from 0.76 on, as we understand it): a variable at
    the top of a file that holds `require("x")` goes, and each place that names it calls `require("x")` itself."""
    for line, name, call in re.findall(r"""^((?:var|const|let) (\w+) = (require\((?:"[^"]+"|'[^']+')\));\n)""", source, flags=re.M):
        rest = source.replace(line, "", 1)
        if re.search(r"(function[^(]*\([^)]*\b%s\b|\bvar %s\b|(?<![.\w])%s\s*=[^=])" % (name, name, name), rest):
            continue  # Another variable of this name, or a second write: Babel looks at scopes, this does not.
        found, before = TOKEN.findall(rest), ""
        for i, token in enumerate(found):
            if token == name and before != ".":
                after = next((t for t in found[i + 1:] if t.strip()), "")
                if not (after == ":" and before in "{,"):  # A key: `{forge: {...}}`.
                    found[i] = call
            before = token if token.strip() else before
        source = "".join(found)
    return source


def metro(files, entries, names=None):
    """With [names] the modules may also `require` what these stand for, a helper, or a file by its path."""
    ids, order = {}, []

    def add(path):
        if path not in ids:
            ids[path] = len(order)
            order.append(path)
        return ids[path]

    for entry in entries:
        add(entry)
    modules = []
    for path in order:  # grows while it is read
        deps = []

        def through_map(found):
            name = found.group(2)
            if name.startswith("."):
                name = posixpath.normpath(posixpath.join(posixpath.dirname(path), name))
            else:
                folder = name.split("/")[0] + "/"
                if name not in names and folder in names:
                    name = names[folder] + name[len(folder):]
                name = names.get(name, BARE.get(name, name))
            for candidate in (name, name + ".js", posixpath.join(name, "index.js")):
                if candidate in files:
                    deps.append(add(candidate))
                    return "require(dependencyMap[%d])" % (len(deps) - 1)
            return found.group(0)

        source = files[path]
        if not re.search(r"(^|/)(bin|dist)/", path):
            if re.search(r"^(import|export) ", source, flags=re.M):
                source = commonjs(source)
            source = (REQUIRE if names is None else ANY_REQUIRE).sub(through_map, source)
        modules.append("__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {\n"
                       "%s\n}, %d, %s);\n" % (source, ids[path], deps))
    return "".join(modules), order


def table(data):
    """(whole strings, string storage as text) of a bytecode file of version 96, 98 or 99."""
    u32 = lambda at: struct.unpack_from("<I", data, at)[0]
    version = u32(8)
    position = 128

    def section(count, entry):
        nonlocal position
        position = (position + 3) & ~3
        start = position
        position += count * entry
        return start

    section(u32(40), 16 if version == 96 else 12)
    section(u32(44), 4)
    section(u32(48), 4)
    small = section(u32(52), 4)
    overflow = section(u32(56), 8)
    storage = section(u32(60), 1)
    strings = set()
    for i in range(u32(52)):
        entry = u32(small + 4 * i)
        utf16, offset, length = entry & 1, entry >> 1 & 0x7FFFFF, entry >> 24
        if length == 255:
            offset, length = u32(overflow + 8 * offset), u32(overflow + 8 * offset + 4)
        raw = data[storage + offset:storage + offset + length * (2 if utf16 else 1)]
        strings.add(raw.decode("utf-16-le" if utf16 else "latin-1", "surrogatepass"))
    return strings, data[storage:storage + u32(60)].decode("latin-1")


def big(library, compiler, work, folder):
    """An app that does everything 20,000 times that HbcLibraries looks at: no step of it may look at all for each."""
    n = range(20_000)
    functions = [
        "exports.news = function (d) { %s };" % " ".join("new J(%d).encrypt(d);" % i for i in n),
        "exports.calls = function (d, k) { %s };" % " ".join("C.AES.encrypt(d, k);" for _ in n),
        "exports.known = function () { %s };" % " ".join("C.x%d = 1;" % i for i in n),
        "exports.unknown = function (o) { %s };" % " ".join("o.x%d = 1;" % i for i in n),
        "exports.given = function (f) { %s };" % " ".join("f(C.DES, %d);" % i for i in n),
        "exports.last = function (d, k) { return C.AES.encrypt(d, k); };",
    ]
    source = library + ("__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {\n"
                        "  var C = require(dependencyMap[0]), J = require(dependencyMap[1]).JSEncrypt;\n  %s\n}, 5, [3, 4, %s]);\n"
                        % ("\n  ".join(functions), ", ".join("3" for _ in n)))
    (work / "big.js").write_text(source, encoding="utf-8", newline="\n")
    subprocess.run([str(compiler), "-emit-binary", "-O", "-g0", "-out", "big.hbc", "big.js"], cwd=work, capture_output=True, check=True)
    (folder / "96-big.hbc.gz").write_bytes(gzip.compress((work / "big.hbc").read_bytes(), 9, mtime=0))


def own(hermesc, work):
    """Compiles our own small library, alone and with each part of attacks.js and uses.js after its five modules. These are committed."""
    folder = ROOT / "own"
    sources = {p.stem: p.read_text(encoding="utf-8") for p in sorted(folder.glob("*.js")) if p.stem not in ("attacks", "uses", "small")}
    end = "}, 4, []);\n"
    library = sources["library"][:sources["library"].index(end) + len(end)]
    for file, start in (("attacks", "attack-"), ("uses", "use-")):
        parts = re.split(r"^//// (\S+)\n", (folder / (file + ".js")).read_text(encoding="utf-8"), flags=re.M)
        sources.update({start + name: library + source for name, source in zip(parts[1::2], parts[2::2])})
    # app/rules.js with small libraries that have the names of the real ones.
    parts = re.split(r"^//// (\S+)\n", (folder / "small.js").read_text(encoding="utf-8"), flags=re.M)
    small = dict(zip(parts[1::2], parts[2::2]))
    parts = re.split(r"^//// (\S+)\n", (ROOT / "app/rules.js").read_text(encoding="utf-8"), flags=re.M)
    app = dict(zip(parts[1::2], parts[2::2]))
    sources["rules"] = metro({**small, **app}, list(small) + list(app), {})[0]
    (work / "own").mkdir(parents=True, exist_ok=True)
    big(library, hermesc[96], work / "own", folder)
    for name, source in sources.items():
        (work / "own" / (name + ".js")).write_text(source, encoding="utf-8", newline="\n")
        for version, compiler in hermesc.items():
            subprocess.run([str(compiler), "-emit-binary", "-O", "-g0", "-out", str(folder / ("%d-%s.hbc" % (version, name))),
                            name + ".js"], cwd=work / "own", capture_output=True, check=True)


def real(folder):
    """case -> (bundle, paths of its modules by number) of what metro/build.sh made: real Metro, not our wrapper."""
    found = {}
    for path in sorted(folder.glob("*.modules.txt")) if folder else []:
        name = path.name[:-len(".modules.txt")]
        paths = [line.split(" ", 1)[1] for line in path.read_text(encoding="utf-8").splitlines()]
        versions = name.split("_")[1:] or ["4.2.0", "1.4.0", "3.5.4"]
        for lib, version in zip(("crypto-js", "node-forge", "jsencrypt"), versions):
            paths = [p.replace("node_modules/%s/" % lib, "%s-%s/" % (lib, version)) for p in paths]
        # What Metro puts in the place of `"crypto": false`.
        paths = ["empty.js" if p == "node_modules/metro-runtime/src/modules/empty-module.js" else p for p in paths]
        found["app-metro-" + name] = ((folder / (name + ".js")).read_text(encoding="utf-8"), paths)
    return found


def main(packages, compilers, work, extracted=None, made=None):
    lines = ["# Written by prove.py."]
    sources = {}
    for name, sha in PACKAGES.items():
        assert hashlib.sha256((packages / name).read_bytes()).hexdigest() == sha, name
        sources[name] = javascript(packages / name)
        lines.append("package %s sha256=%s" % (name, sha))
    for name in sorted({case[0] for case in CASES.values()} - set(PACKAGES)):
        if extracted is None or not (extracted / name / "package").is_dir():
            lines.append("package %s MISSING: not proven" % name)
            continue
        sources[name], sha = unpacked(extracted / name)
        lines.append("unpacked %s js-tree-sha256=%s (registry checksum not checked)" % (name, sha))
    known = knowledge()
    wrong = []
    hermesc = {v: compilers / p / "package" / "hermesc" / "win64-bin" / "hermesc.exe" for v, p in COMPILERS.items()}
    for version, compiler in hermesc.items():
        lines.append("compiler %d package=%s sha256=%s" % (version, COMPILERS[version],
                                                          hashlib.sha256(compiler.read_bytes()).hexdigest()))
    lines.append("options -emit-binary -O -g0")
    work.mkdir(parents=True, exist_ok=True)
    assert not any(work.iterdir()), "the work folder must be empty"
    for case, (package, entries, expected) in CASES.items():
        if package not in sources:
            continue
        source, order = metro(sources[package], entries)
        modules = len(order)
        for version, compiler in hermesc.items():
            out = work / "out" / str(version)
            out.mkdir(parents=True, exist_ok=True)
            (out / (case + ".js")).write_text(source, encoding="utf-8", newline="\n")
            done = subprocess.run([str(compiler), "-emit-binary", "-O", "-g0", "-out", case + ".hbc", case + ".js"],
                                  cwd=out, capture_output=True)
            if done.returncode != 0:
                first = next((l for l in done.stderr.decode("utf-8", "replace").splitlines() if "error:" in l), "")
                lines.append("%s %d NOT COMPILED %s" % (case, version, first.split("error:")[-1].strip()))
                wrong.append(case)
                continue
            data = (out / (case + ".hbc")).read_bytes()
            strings, storage = table(data)
            # The scanner's rule for a readable file.
            named = sorted(library for library, (markers, groups) in known.items()
                           if (any(strings.issuperset(g) for g in groups) if groups else strings.intersection(markers)))
            markers = [m for library in known.values() for m in library[0]] + ["Salted__"]
            whole = [m for m in markers if m in strings]
            inside = [m for m in markers if m not in strings and m in storage]
            ok = ",".join(named) == expected
            if not ok:
                wrong.append(case)
            lines.append("%s %d modules=%d bytes=%d named=%s%s whole=%s inside-only=%s" % (
                case, version, modules, len(data), ",".join(named) or "-", "" if ok else " UNEXPECTED",
                ",".join(whole) or "-", ",".join(inside) or "-"))
    bundles = {case: (*app_files(sources, apps, change), names) for case, (apps, names, change) in APPS.items()}
    for case, plain in INLINE.items():
        files, entries, names = bundles[plain]
        bundles[case] = ({p: t if re.search(r"/(bin|dist)/", p) else inline(t) for p, t in files.items()}, entries, names)
    files, _ = app_files(sources, [], None)
    for lib in LIBRARIES:
        bundles["library-files-" + lib] = (files, library_files(lib, files), {})
    texts = {case: metro(*bundle) for case, bundle in bundles.items()}
    texts.update(real(made))
    for case, (source, order) in texts.items():
        (work / "out" / (case + ".txt")).write_text("\n".join(order) + "\n", encoding="utf-8", newline="\n")
        for version, compiler in hermesc.items():
            out = work / "out" / str(version)
            (out / (case + ".js")).write_text(source, encoding="utf-8", newline="\n")
            subprocess.run([str(compiler), "-emit-binary", "-O", "-g0", "-out", case + ".hbc", case + ".js"],
                           cwd=out, capture_output=True, check=True)
            lines.append("%s %d modules=%d bytes=%d" % (case, version, len(order), (out / (case + ".hbc")).stat().st_size))
    own(hermesc, work)
    text = "\n".join(lines) + "\n"
    (ROOT / "results.txt").write_text(text, encoding="utf-8", newline="\n")
    print(text)
    if wrong:
        sys.exit("unexpected: " + ", ".join(sorted(set(wrong))))


if __name__ == "__main__":
    main(*(Path(a).resolve() for a in sys.argv[1:6]))
