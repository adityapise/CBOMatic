# Real Hermes bytecode with known answers

Our own JavaScript (`src/`, Apache-2.0) compiled with the Hermes compiler (MIT, not committed).

| Bytecode | npm package version of the compiler |
|---|---|
| 96 | 0.17.0 |
| 98 | 250829098.0.19 |
| 99 | 260318099.0.9 |

- `bin/<version>/`: compiled with `-O -g0`; `<name>-O0.hbc` with `-O0 -g0`.
- `classes` is for 98 and 99 only: the 96 compiler rejects `class`.
- `dump/<version>/`: `-b -dump-bytecode` output of each binary, LF line ends.
- `instructions.txt`: per binary, the number and SHA-256 of all instructions with their offsets and raw operands
  (`-b -dump-bytecode -pretty=false`).
- `long.hbc.gz`: more than 65,535 strings, built by `regenerate.py` from a source it generates (property names
  for 96, string literals for 98 and 99). Only an extract of its dump is kept.
- Small files stay under 600 KB, the `long` files under 1.5 MB.
- `hermes.lock`: compiler versions and SHA-256, options, SHA-256 of every file here. `HermesFixturesTest` checks it.

Rebuild: `python -I regenerate.py <folder holding <package version>/package/hermesc/win64-bin>`.
Any change to a file here, this one included, needs a rebuild of the lock.
