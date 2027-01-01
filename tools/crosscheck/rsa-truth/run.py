"""Build Truth.java and Spy.java, and run it on an emulator that is already up.

python -I run.py OUT_DIR [emulator-NNNN]

Writes OUT_DIR/truth.apk (to scan) and, with a serial, OUT_DIR/device.log.
"""
import os
import pathlib
import shutil
import subprocess
import sys
import zipfile

HERE = pathlib.Path(__file__).resolve().parent
ON_DEVICE = "/data/local/tmp/rsa-truth.apk"
MANIFEST = ('<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="t.truth">'
            '<uses-sdk android:minSdkVersion="26" android:targetSdkVersion="34"/>'
            '<application android:hasCode="true"/></manifest>')


def newest(sdk, tool):
    versions = sorted((sdk / "build-tools").iterdir(), key=lambda p: [int(x) for x in p.name.split(".")])
    for folder in reversed(versions):
        for name in (tool, tool + ".exe", tool + ".bat"):
            if (folder / name).is_file():
                return str(folder / name)
    sys.exit(tool + " is not in the Android SDK")


def call(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True).stdout


def main():
    if len(sys.argv) not in (2, 3):
        sys.exit(__doc__)
    serial = sys.argv[2] if len(sys.argv) == 3 else None
    if serial and not serial.startswith("emulator-"):
        sys.exit("only an emulator, never a phone")
    home = os.environ.get("ANDROID_HOME") or os.path.join(os.environ.get("LOCALAPPDATA", ""), "Android", "Sdk")
    sdk = pathlib.Path(home)
    android_jar = str(sdk / "platforms" / "android-34" / "android.jar")
    out = pathlib.Path(sys.argv[1]).resolve()
    classes, dex = out / "classes", out / "dex"
    for folder in (classes, dex):
        shutil.rmtree(folder, ignore_errors=True)
        folder.mkdir(parents=True)
    call("javac", "--release", "8", "-nowarn", "-classpath", android_jar, "-d", str(classes), str(HERE / "Truth.java"), str(HERE / "Spy.java"))
    call(newest(sdk, "d8"), "--min-api", "26", "--lib", android_jar, "--output", str(dex),
         *sorted(str(c) for c in classes.rglob("*.class")))
    manifest, apk = out / "AndroidManifest.xml", out / "truth.apk"
    manifest.write_text(MANIFEST, encoding="utf-8")
    call(newest(sdk, "aapt2"), "link", "-I", android_jar, "--manifest", str(manifest), "-o", str(apk))
    with zipfile.ZipFile(apk, "a") as z:
        z.write(dex / "classes.dex", "classes.dex")
    if not serial:
        return
    adb = str(sdk / "platform-tools" / "adb")
    call(adb, "-s", serial, "push", str(apk), ON_DEVICE)
    try:
        log = call(adb, "-s", serial, "shell",
                   f"CLASSPATH={ON_DEVICE} app_process /data/local/tmp t.Truth")
    finally:
        call(adb, "-s", serial, "shell", "rm", "-f", ON_DEVICE)
    (out / "device.log").write_text(log.replace("\r", ""), encoding="utf-8", newline="\n")
    print(log.replace("\r", ""), end="")


if __name__ == "__main__":
    main()
