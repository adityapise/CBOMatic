# Hermes opcode lists

`<bytecode version>/BytecodeList.def` is `include/hermes/BCGen/HBC/BytecodeList.def` of
[facebook/hermes](https://github.com/facebook/hermes), unchanged, under the MIT licence in `LICENSE`.

| Bytecode | Commit | SHA-256 |
|---|---|---|
| 96 | 829dcd74f5b774d19a86ab1dc47e3dee9e44d190 | 62bfc95c5ab7d96bc58c31f1a9faa8772afb9500d5f87e541c8a3623645f1a85 |
| 98 | 40b4c8d4e22ed2b9af46aba81aec3ca8aa5e169c | 0fb3a6b977fbf327f8bf019e7f78690e838cdb06c5d6ae1919e2fff3147448e7 |
| 99 | 68272abc6b3079246c1972be443f595be07dde08 | e563431c40f75b584f8e65ab2c1d09879adc074bd0fc9f70281afdfb83eca483 |

`./gradlew :tools:generateHermesOpcodes` writes `analyzers/src/main/resources/cbomatic/hermes/opcodes.txt` from them.
The generator adds the string and function operand kinds that the lists describe in their comments but do not
annotate (`UNDECLARED` in `HermesOpcodeGenerator`).
