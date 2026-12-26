# M0-04: Child-JVM cost on Windows, OOM exit code, process-tree kill, parent heap
Date: 2026-12-17   Agent session: M0-04   Appendix G items: E12

## Answer (one paragraph, yes/no first)

**Yes on all four questions, for JDK 17, 21 and Temurin 25 (25.0.5.1, tested on 17 Dec 2026 after the owner approved the download).**

1. **One child JVM costs about 0.25 s to start on Windows** (median 247–261 ms to the first stdout line, p90 ≤ 317 ms). A whole child run takes about 1 s median: start, writing 200 spool files of 50 000 findings, and exit.
   - On this machine the on-access scanner is **Sophos Intercept X**; Defender is in passive mode.
   - In **80 Windows runs: 0 `AccessDenied`, 0 `NoSuchFile`, 0 other IO errors**. That covers the child writing, the parent reading and the parent deleting.
   - `%LOCALAPPDATA%\cbomatic\tmp` and `%TEMP%` perform the same (within 5–10 %).
   - `force(true)` (fsync) on every spool file costs +10 % to +30 % write time and is not needed. See the flush proposal.
2. **The exit code under `-XX:+ExitOnOutOfMemoryError` is 3** on JDK 17 (Oracle 17.0.12 on Windows, Temurin 17.0.21.1 on Linux) JDK 21 (Oracle 21.0.7) and **Temurin 25.0.5.1 on Windows and Linux**. stderr says `Terminating due to java.lang.OutOfMemoryError: Java heap space`, and no `hs_err.log` is written.
3. **`descendants()` + `destroyForcibly()` ends the child and its grandchild on both Windows and Linux, but only if the descendants are listed before the child dies.**
   - Plain `destroy()` ends the child only: Windows exit 1, Linux exit 143 (SIGTERM). The grandchild survives.
   - If `descendants()` is called after the child is gone: on Linux it returns nothing, because the grandchild was re-parented. On Windows it still finds the grandchild through the stale parent PID, which is unreliable because PIDs get reused.
   - On Windows, `descendants()` also lists one `conhost.exe` per console process.
4. **A fixed `-Xmx512m` parent is enough for 50 000 findings:** 79 MB live, 0.8–0.9 s on Windows. It still works at 100 000 findings (157 MB live) and **runs out of memory at 150 000**, with this naive load-everything approach. The real check against the largest fixture repeats in T05a, as the prompt says.

## Method (commands run, inputs used with SHA-256, versions)

- Standalone build `spikes/e12-childjvm/` (not in the main settings): `./gradlew -p spikes/e12-childjvm installDist`. Kotlin 2.5.0 with JDK 21 toolchain and release 17, plus kotlinx-serialization-json 1.13.0. Parent runs: `java -Xmx512m -cp "build/install/e12/lib/*" e12.MainKt <mode> …`.
- Runtimes:
  - Windows 11 Pro 26300: Oracle JDK 17.0.12 and 21.0.7. These are HotSpot builds like Temurin; Temurin is not installed on Windows here.
  - Linux: WSL2 Ubuntu (kernel 6.6.87.2), Temurin JRE 17.0.21.1+2 (from M0-03).
  - 20 logical CPUs.
- AV state (PowerShell):
  - `Get-MpComputerStatus` → `AMRunningMode: Not running`, `RealTimeProtectionEnabled: False`.
  - `root/SecurityCenter2 AntivirusProduct` → Sophos Endpoint, Sophos Intercept X (active), Windows Defender (passive).
  - Running services: Sophos Endpoint Defense Service, Sophos MCS Agent, Sophos Network Threat Protection.
- **Child launch, exactly as in A.5:**
  - `<java>` = `ProcessHandle.current().info().command()`, falling back to `java.home`. The child is started as `"<java>" @"<tmp>/child.args"`.
  - The argument file holds one argument per line, with forward-slash paths in double quotes. Its contents: `-Xmx2g`, `-XX:+ExitOnOutOfMemoryError`, `-XX:-HeapDumpOnOutOfMemoryError`, `-XX:ErrorFile=`, the UTF-8 encoding flags, `-Duser.*`, `-Djava.io.tmpdir="<tmp>/jtmp"`, `-cp "<parent class path>"`.
  - The child prints `READY` first, which the parent uses for the start-to-first-line time.
- **`bench`:** 1 warm-up run plus 20 measured runs per configuration. Each run:
  - The parent creates `<base>/scan-<n>` and starts the child.
  - The child writes `spool/units.json`, then 200 spool files of 250 findings each (50 000 findings, about 24 MB). Each file is written to `.part` with `FileChannel` and `CREATE_NEW` (optionally `force(true)`), then `Files.move(ATOMIC_MOVE)`.
  - The parent waits for exit, then loads every spool file, decodes it, merges, sorts and serialises once.
  - It deletes the tree (5 retries, 50 ms apart; every exception counted), then measures the live heap after a GC.
  - Configurations: `%LOCALAPPDATA%\cbomatic\tmp` and `%TEMP%\e12-bench`, each with fsync off and on. Plus Linux `/tmp` with fsync off.
- **`oom`:** child with `-Xmx64m` that keeps allocating 8 MB arrays. Exit code and stderr recorded.
- **`kill`:** the child starts a grandchild `java … sleep` and then sleeps.
  - The parent lists `p.descendants()`, calls `destroy()`, waits 5 s, calls `destroyForcibly()` if needed, then `destroyForcibly()` on the listed descendants.
  - Control run: `destroyForcibly()` first, then `descendants()`.
- **`heap`:** the child writes N findings (200–1 600 files × 250–500). The parent, with `-Xmx512m`, loads, merges and serialises them, with N from 50 000 to 800 000.
- Synthetic finding shape: bomRef, ruleIds, assetType, algorithm, keySize, mode, usage, confidence, location (file/class/method/offset), 2 evidence strings, owner. That is about 490 bytes of JSON per finding.

## Evidence (output excerpts; primary-source links with file path + line + commit/tag)

**Q1, child cost (ms, 20 runs each, JDK 17, after 1 warm-up):**

| Platform / temp dir | fsync | start → first line (median / p90 / max) | child total | spool write, 200 files | parent load + merge + serialise | IO errors |
|---|---|---|---|---|---|---|
| Windows `%LOCALAPPDATA%\cbomatic\tmp` | off | 261 / 273 / 294 | 968 / 1055 / 1145 | 673 / 769 / 799 | 913 / 957 / 1060 | 0 |
| Windows `%LOCALAPPDATA%\cbomatic\tmp` | on | 254 / 317 / 616 | 1230 / 1284 / 1701 | 878 / 957 / 1395 | 937 / 1019 / 1296 | 0 |
| Windows `%TEMP%` | off | 253 / 274 / 300 | 1024 / 1073 / 1178 | 734 / 764 / 829 | 955 / 982 / 1235 | 0 |
| Windows `%TEMP%` | on | 247 / 279 / 771 | 1091 / 1154 / 1380 | 804 / 851 / 885 | 898 / 947 / 1251 | 0 |
| Linux (WSL) `/tmp`, Temurin 17 | off | 210 / 248 / 336 | 584 / 652 / 719 | 348 / 360 / 382 | 207 / 232 / 579 | 0 |

- Every run: `exit codes: [0]  child IO errors: 0  parent errors: {}`.
- Windows writes and reads take 2–4× as long as Linux (WSL ext4). That is consistent with on-access scanning plus NTFS, but this spike cannot separate the two, because Sophos cannot be turned off here.

**Q2, OOM exit code:**
```
OOM java=17.0.12 vendor=Oracle Corporation os=Windows 11 exit=3
  child> Terminating due to java.lang.OutOfMemoryError: Java heap space
  hs_err.log exists: false
OOM java=21.0.7 vendor=Oracle Corporation os=Windows 11 exit=3      (same stderr)
OOM java=17.0.21.1 vendor=Eclipse Adoptium os=Linux exit=3          (same stderr)
OOM java=25.0.5.1 vendor=Eclipse Adoptium os=Windows 11 exit=3      (same stderr)
OOM java=25.0.5.1 vendor=Eclipse Adoptium os=Linux exit=3           (same stderr)
```
Temurin 25 JREs: Windows zip `OpenJDK25U-jre_x64_windows_hotspot_25.0.5.1_2.zip` SHA-256 `3260a1b9899f30ac80d737daafc053042c525249f52d066101fbf81d78d73f25`; Linux tarball SHA-256 `2edef9e4f81ec5ee426d023336d4cfbd7b4644e99884e7a73a6a867b70b17acf`. Both equal the package checksums from the Adoptium API. Unpacked in `D:\Aditya\pqc-scanner\jdks\` (outside the repo) and in WSL `~/jdks`. The kill test on 25 gives the same result as on 17 and 21 on both OSes, and so does `heap` with 50 000 findings (80 MB live, 886 ms).

**JDK 25 and Mordant (closes the M0-03 P01 note):** on Temurin 25, Mordant 3.1.1 still uses **JNA**, not FFM. Every run prints 4 `WARNING: A restricted method in java.lang.System has been called … com.sun.jna.Native …` lines to stderr. With `--enable-native-access=ALL-UNNAMED` the count is 0 on Windows and Linux. JDK 17.0.12 and 21.0.7 accept the flag without error, so it can go into every launcher.

**Q3, kill:**
```
KILL os=Windows 11 java=21.0.7 child=19936 grandchild=30196 descendants()=[46420:conhost.exe, 30196:java.exe, 48528:conhost.exe]
  destroy(): child exited within 5 s = true, exit=1, after 0 ms; grandchild alive=true
  after destroyForcibly on snapshot: child alive=false grandchild alive=false
  control (descendants() after child died): grandchild=19860 found=[19860:java.exe, 20648:conhost.exe] grandchild alive=true
KILL os=Linux java=17.0.21.1 child=446 grandchild=467 descendants()=[467:java]
  destroy(): child exited within 5 s = true, exit=143, after 324 ms; grandchild alive=true
  after destroyForcibly on snapshot: child alive=false grandchild alive=false
  control (descendants() after child died): grandchild=510 found=[] grandchild alive=true
```

**Q4, parent heap (`-Xmx512m`, JDK 17, Windows):**

| Findings | Spool size | Result | Load + merge + serialise | Live heap after load (after GC) |
|---|---|---|---|---|
| 50 000 | 24 MB | OK | 784 ms | 79 MB |
| 100 000 | 48 MB | OK | 1 240 ms | 157 MB |
| 150 000 | 73 MB | **OutOfMemoryError** (caught in the spike) | — | — |
| 175 000 / 200 000 / 400 000 / 800 000 | 85 / 97 / 195 / 391 MB | OutOfMemoryError | — | — |

The live set is about 1.6 KB per finding. The peak during load is higher, because it holds each file's text, the decoded objects, the `groupBy` map and the output string at the same time.

**Build note for P01:** `kotlin { jvmToolchain(21) }` plus `jvmTarget 17` also needs `tasks.withType<JavaCompile> { options.release.set(17) }`. Without it, Gradle stops with "Inconsistent JVM-target compatibility … 'compileJava' (21) and 'compileKotlin' (17)", even with no Java sources.

## Impact on DESIGN (section and data file, proposed new text; or "none")

1. **Appendix A.5, the child outcome table, OOM row:** replace the M0 E12 marker with "exit code 3 confirmed on HotSpot 17, 21 and Temurin 25, Windows and Linux (M0-04); stderr `Terminating due to java.lang.OutOfMemoryError`; no `hs_err.log`." The rule "3, or a stderr line containing `java.lang.OutOfMemoryError`" stays. Both signals are seen.
2. **Appendix A.5, the TIMED_OUT row, exact order:**
   > `val tree = child.descendants().toList()` **first**; then `child.destroy()`; wait 5 s; `child.destroyForcibly()` if alive; then `destroyForcibly()` on every handle in `tree`, and on any further `descendants()` of those handles that are still alive. Never call `descendants()` only after the child has died: Linux re-parents the grandchildren (none found), and Windows may still match a reused PID.

   The tree normally holds only `conhost.exe` on Windows, because v0.1 analyzers start no processes. The rule matters for v0.2 D8 and any future helper.
3. **Appendix A.5, spool, flush strategy (proposal):**
   > Write `.part` with `CREATE_NEW`, close, `Files.move(ATOMIC_MOVE)`. No `force()`: the spool only has to survive a crash of the child JVM, not of the OS. Data the child has written sits in the OS cache, which the parent reads. A power loss ends the parent too.

   On `AccessDeniedException` / `NoSuchFileException` during the move, the parent's read or the delete: retry 5 times, 50 ms apart, then `CBM-W002` (likely antivirus; §11.3). The M0-04 runs saw 0 such errors, so the retry is a safeguard.
4. **§4.4 "Parent fails" and Appendix A.5:** add the measured limit and a cap:
   > The 512 MB parent post-processes about 100 000 findings (≈ 1.6 KB live each); it runs out of memory between 100 000 and 150 000 (M0-04, synthetic). The child applies a findings budget of **100 000 per scan** (`defaults.yaml`). Beyond it, the unit result is truncated with the signal `FINDINGS-CAPPED`, coverage REDUCED. The parent decodes spool files one at a time into the merger instead of holding all file texts.

   This keeps the fallback inside 512 MB with about 3× headroom at the 50 000 case. T05a checks the real largest fixture.
5. **§11.3 temp dir:** no change. `%LOCALAPPDATA%\cbomatic\tmp` showed no penalty against `%TEMP%`, so keep it for the short path. The spike leaves an empty `%LOCALAPPDATA%\cbomatic\` folder, and the product should do the same: delete `tmp\<scan>` only.
6. **§3.3 / NFR-4 budget note:** a child JVM adds about 0.25 s of start-up and about 1 s per 50 000 findings on Windows (write plus parent read). That is small against the NFR-4 targets.
7. **Appendix G, E12 row:** "Answered 17 Dec 2026 (M0-04): child start ≈ 0.25 s, no AV IO errors in 80 Windows runs (Sophos Intercept X); OOM exit 3 on 17, 21 and Temurin 25; snapshot descendants before destroy; 512 MB parent OK to ~100 000 findings; launchers pass `--enable-native-access=ALL-UNNAMED`."
8. **P01 build template:** add `tasks.withType<JavaCompile>().configureEach { options.release.set(17) }` next to `jvmToolchain(21)` (build note above).
9. **Appendix A.17 launchers and A.5 `child.args`:** add `--enable-native-access=ALL-UNNAMED` (accepted by 17, 21 and 25). This removes the 4 JNA warning lines on JDK 25, which would otherwise appear on every run of the bundled runtime.

## Open points for the owner

1. ~~Temurin 25~~ **Done 17 Dec 2026** (owner: "download 25 and test"): exit 3 on Windows and Linux. Also found: launchers need `--enable-native-access=ALL-UNNAMED` (Impact 9).
2. **Decided 17 Dec 2026: cap it.** ~~Findings cap of 100 000 per scan (Impact 4).** A real bank APK has at most a few thousand crypto findings, so the cap protects against hostile or generated inputs. Do you accept the cap and the `FINDINGS-CAPPED` signal, or do you prefer a bigger parent heap (`-Xmx1g`)?
3. **Sophos, not Defender.** The AV numbers come from Sophos Intercept X, because Defender is passive on this machine. Bank vendors often use Defender or another product, so the timings may differ on their machines. The code path (retry, then `CBM-W002`) is the same either way.

Applied to DESIGN on 17 Dec 2026: §4.4 Parent fails; A.5 child.args, spool flush + retry, OOM and TIMED_OUT rows, failure path, findings budget; A.15 signal `FINDINGS-CAPPED`; A.17 launchers; App B CLI row; App G E12. Impact 5 and 6 need no edit; Impact 8 was already in A.13.
