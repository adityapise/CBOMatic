# hostile-react-native

Our own test input: a small Hermes bytecode 96 bundle with one function whose name is hostile (formula start, `;`,
right-to-left mark, control characters, HTML, 100,000 letters). The function calls `AES.encrypt` of crypto-js.
`ReactNativeHostileTest` scans it and checks every output. It is never run.

`hostile.hbc` (SHA-256 `8116db37d9992d77a895ab4d7d49db9734df5e848304b8c96e287d352868377e`) is the prelude and the crypto-js 4.2.0 modules of the Metro bundle named in
`../demo-react-native/README.md`, then one module of ours (Apache-2.0), compiled with the same `hermesc` 0.17.0:
`hermesc -emit-binary -O -g0`. The module:

```js
var o = { "=HYPERLINK(...);<RLO and control characters><img src=x>,\"AAAA...": function (x) { return require("crypto-js").AES.encrypt(x, x); } };
module.exports = o;
```

Licences: crypto-js (MIT, `../demo-react-native/licences/crypto-js.txt`), Metro polyfills (MIT,
`../demo-react-native/licences/metro-react-native.txt`).
