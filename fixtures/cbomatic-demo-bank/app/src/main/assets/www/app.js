// droidcbom demo bank (test fixture): a JS asset with a PEM public key in a string literal with \n escapes (§10 #2).
// Test key only (EC P-256).
var DEMO_BANK_JS_KEY = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEr1bDpgh21fkXk4gO3cps/sRNwU7f\nX4Oq7E9OaNyk/B3l7O+XeSCmp+gFNkf4QG+tD4WUTtiIvz5BMiumiNRGmg==\n-----END PUBLIC KEY-----\n";
function demoBankKeyLength() { return DEMO_BANK_JS_KEY.length; }
