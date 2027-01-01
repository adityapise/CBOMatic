// CBOMatic test input (Apache-2.0). Metro modules where a quick reader names the wrong module.
// 1 and 2: the same code, other dependencies. 20 is defined twice. 30 and 31 export each other's export.
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var lib = require(dependencyMap[0]);
  exports.run = function same1(d) { return lib.run(d); };
}, 1, [10]);
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var lib = require(dependencyMap[0]);
  exports.run = function same2(d) { return lib.run(d); };
}, 2, [11]);
__d(function (g, require, d, a, module, exports, map) { module.exports = require(map[0]).make(); }, 10, [30]);
__d(function (g, require, d, a, module, exports, map) { module.exports = require(map[0]).make(); }, 11, [31]);
__d(function (g, require, d, a, module, exports, map) { exports.first = 1; }, 20, []);
__d(function (g, require, d, a, module, exports, map) { exports.second = 2; }, 20, []);
__d(function (g, require, d, a, module, exports, map) {
  var lib = require(map[0]);
  exports.swap = function () { lib = require(map[1]); };
  exports.twice = function twice(d) { return lib.run(d); };
  exports.defined = function defined(d) { return require(map[2]).run(d); };
}, 3, [10, 11, 20]);
__d(function (g, require, d, a, module, exports, map) {
  map[0] = 11;
  exports.changed = function changed(d) { return require(map[0]).run(d); };
}, 4, [10]);
var deps = [10];
__d(function (g, require, d, a, module, exports, map) {
  exports.outside = function outside(d) { return require(map[0]).run(d); };
}, 5, deps);
deps[0] = 11;
__d(function (g, require, d, a, module, exports, map) {
  function lookalike(e) { return e && e.__esModule ? e : { default: e.inner }; }
  var lib = lookalike(require(map[0]));
  exports.fake = function fake(d) { return lib.default.run(d); };
}, 6, [10]);
__d(function (g, require, d, a, module, exports, map) { exports.a = require(map[0]).a; }, 30, [31]);
__d(function (g, require, d, a, module, exports, map) { exports.a = require(map[0]).a; }, 31, [30]);
__d(function (g, require, d, a, module, exports, map) {
  exports.circle = function circle(d) { return require(map[0]).a.run(d); };
}, 32, [30]);
