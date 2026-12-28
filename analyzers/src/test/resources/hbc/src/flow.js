// CBOMatic test input (Apache-2.0). A branch, a closure, an exception handler and a UTF-16 string.
function counter(start) {
  var n = start;
  return function () {
    n = n + 1;
    return n;
  };
}

function choose(flag, print) {
  var next = counter(10);
  if (flag) {
    print(next());
  } else {
    print('\u0915\u0942\u091f\u0932\u0947\u0916\u0928 utf16');
  }
  try {
    print(JSON.parse(flag));
  } catch (e) {
    print(e.message);
  }
  return next;
}

module.exports = choose;
