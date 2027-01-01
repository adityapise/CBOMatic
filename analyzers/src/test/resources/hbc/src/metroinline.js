// CBOMatic test input (Apache-2.0). In 98 and 99 `-O` puts `walk` into its own callback, which then makes itself.
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  exports.run = function (d) { return d; };
}, 0, []);
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  var lib = require(dependencyMap[0]);
  function walk(list) {
    var seen = 0;
    list.forEach(function (one) { seen = seen + 1; lib.run(one); if (one.list) walk(one.list); });
    return seen;
  }
  exports.walk = walk;
}, 1, [0]);
// `plain` captures nothing: 98 and 99 make it without an environment.
__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {
  function plain(d) { return d.next ? plain(d.next) : d; }
  exports.plain = plain;
  exports.lazy = function lazy(d) { return require(dependencyMap[0]).run(plain(d)); };
}, 2, [0]);
