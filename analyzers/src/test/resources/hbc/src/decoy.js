// CBOMatic test input (Apache-2.0). The words of crypto.js in unrelated places: nothing here is encryption.
var mailer = {
  encrypt: function (text) { return text.split('').reverse().join(''); }
};

var teams = { AES: 'Accounts and Expense Services', ECB: 'European Central Bank' };

var help = 'CryptoJS.AES.encrypt with mode ECB is only a sentence in this file';

function show(print, name) {
  print(mailer.encrypt(name));
  print(teams.AES);
  print(teams.ECB);
  print(help);
  print('AES');
  print('ECB');
}

module.exports = show;
