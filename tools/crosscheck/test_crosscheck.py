"""python -I test_crosscheck.py"""
import pathlib
import struct
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import compare  # noqa: E402
import rsa_sites  # noqa: E402

GEN = "Ljava/security/KeyPairGenerator;"
GET = GEN + ".getInstance:(Ljava/lang/String;)" + GEN


def dump(body, catches="      catches       : (none)", name="t.A.f:(Z)V"):
    lines = [f"001c10:            |[001c10] {name}"]
    lines += [f"001c20: 0000      |{line}" for line in body]
    return lines + [catches, "      positions     :"]


def one(body, **kw):
    return list(rsa_sites.parse(dump(body, **kw), "classes.dex"))


def start(name='"RSA"'):
    return [f"0000: const-string v0, {name} // string@0001",
            "0002: invoke-static {v0}, " + GET + " // method@0001",
            "0005: move-result-object v0"]


INIT = "invoke-virtual {v0, v1}, " + GEN + ".initialize:(I)V // method@0002"


class Sites(unittest.TestCase):
    def test_name_size_and_symbol(self):
        rows = one(start() + ["0006: const/16 v1, #int 1024 // #400", "0008: " + INIT, "000b: return-void"])
        self.assertEqual(1, len(rows))
        row = rows[0]
        self.assertEqual("Lt/A;->f(Z)V", row["symbol"])
        self.assertEqual(("KeyPairGenerator.getInstance", "RSA", [1024], 2),
                         (row["api"], row["name"], row["sizes"], row["offset"]))

    def test_size_chosen_in_a_branch_is_unknown(self):
        rows = one(start() + ["0006: const/16 v1, #int 1024 // #400",
                              "0008: if-eqz v3, 000c // +0004",
                              "000a: const/16 v1, #int 2048 // #800",
                              "000c: " + INIT, "000f: return-void"])
        self.assertEqual([None], rows[0]["sizes"])

    def test_size_set_before_a_branch_stays(self):
        rows = one(start() + ["0006: const/16 v1, #int 1024 // #400",
                              "0008: if-eqz v3, 000c // +0004",
                              "000a: const/4 v2, #int 1 // #1",
                              "000c: " + INIT, "000f: return-void"])
        self.assertEqual([1024], rows[0]["sizes"])

    def test_name_chosen_in_a_branch_is_unknown(self):
        rows = one(['0000: const-string v0, "RSA" // string@0001',
                    "0002: if-eqz v3, 0006 // +0004",
                    '0004: const-string v0, "EC" // string@0002',
                    "0006: invoke-static {v0}, " + GET + " // method@0001",
                    "0009: return-void"])
        self.assertEqual([None], [r["name"] for r in rows])

    def test_catch_handler_knows_nothing(self):
        rows = one(['0000: const-string v0, "RSA" // string@0001',
                    "0002: return-void",
                    "0003: invoke-static {v0}, " + GET + " // method@0001",
                    "0006: return-void"],
                   catches="      catches       : 1\n        0x0000 - 0x0002\n"
                           "          <any> -> 0x0003")
        self.assertEqual([None], [r["name"] for r in rows])

    def test_switch_cases_come_from_the_dex_bytes(self):
        # The payload is at file offset 8: one case, 8 code units after the switch at address 2.
        data = bytes(8) + struct.pack("<HHii", 0x0100, 1, 0, 8)
        lines = dump(['0000: const-string v0, "RSA" // string@0001',
                      "0002: packed-switch v3, 00000010 // +0000000e",
                      "0005: return-void",
                      "000a: invoke-static {v0}, " + GET + " // method@0001",
                      "000d: return-void"])
        lines.insert(-2, "000008: 0001      |0010: packed-switch-data (6 units)")
        self.assertEqual(["RSA"], [r["name"] for r in rsa_sites.parse(lines, "classes.dex", data)])

    def test_a_case_that_changes_the_name_makes_it_unknown(self):
        data = bytes(8) + struct.pack("<HHii", 0x0200, 1, 5, 5)
        lines = dump(['0000: const-string v0, "RSA" // string@0001',
                      "0002: sparse-switch v3, 00000010 // +0000000e",
                      '0005: const-string v0, "EC" // string@0002',
                      "0007: invoke-static {v0}, " + GET + " // method@0001",
                      "000a: return-void"])
        lines.insert(-2, "000008: 0002      |0010: sparse-switch-data (6 units)")
        self.assertEqual([None], [r["name"] for r in rsa_sites.parse(lines, "classes.dex", data)])

    def test_size_of_a_spec_that_is_only_built(self):
        spec = "Ljava/security/spec/RSAKeyGenParameterSpec;"
        rows = one(["0000: const/16 v2, #int 3072 // #c00",
                    "0002: invoke-direct {v1, v2, v4}, " + spec + ".<init>:(ILjava/math/BigInteger;)V // m",
                    "0005: return-void"])
        self.assertEqual([[3072]], [r["sizes"] for r in rows])

    def test_other_algorithm_gives_no_row(self):
        self.assertEqual([], one(start('"EC"') + ["0006: return-void"]))

    def test_cipher_mode(self):
        cipher = "Ljavax/crypto/Cipher;"
        rows = one(['0000: const-string v0, "RSA/ECB/PKCS1Padding" // string@0001',
                    "0002: invoke-static {v0}, " + cipher + ".getInstance:(Ljava/lang/String;)" + cipher + " // m",
                    "0005: move-result-object v0",
                    "0006: const/4 v1, #int 2 // #2",
                    "0007: invoke-virtual {v0, v1, v2}, " + cipher + ".init:(ILjava/security/Key;)V // m",
                    "000a: return-void"])
        self.assertEqual(["decrypt"], rows[0]["modes"])

    def test_size_from_a_key_spec(self):
        spec = "Ljava/security/spec/RSAKeyGenParameterSpec;"
        rows = one(start() + [f"0006: new-instance v1, {spec} // type@0001",
                              "0008: const/16 v2, #int 3072 // #c00",
                              "000a: invoke-direct {v1, v2, v4}, " + spec + ".<init>:(ILjava/math/BigInteger;)V // m",
                              "000d: invoke-virtual {v0, v1}, " + GEN +
                              ".initialize:(Ljava/security/spec/AlgorithmParameterSpec;)V // m",
                              "0010: return-void"])
        self.assertEqual([[3072]], [r["sizes"] for r in rows if r["api"].startswith("KeyPair")])
        self.assertIn("RSAKeyGenParameterSpec.<init>", [r["api"] for r in rows])


class Compare(unittest.TestCase):
    def test_three_groups(self):
        def component(name, symbol, location="classes.dex"):
            return {"name": name, "evidence": {"occurrences": [{"location": location, "symbol": symbol}]}}

        def site(symbol, name="RSA"):
            return {"dex": "classes.dex", "symbol": symbol, "offset": 2, "api": "Cipher.getInstance",
                    "name": name, "sizes": [], "modes": [], "keys": []}

        cbom = {"components": [component("RSA-2048", "La;->both()V"), component("RSA", "La;->ours()V"),
                               component("RSA", "v1 signer", "META-INF/CERT.RSA"), component("AES", "La;->aes()V")]}
        result = compare.compare([site("La;->both()V"), site("La;->second()V"), site("La;->ours()V", None)], cbom)
        self.assertEqual(["La;->both()V"], [r[1] for r in result["both"]])
        self.assertEqual(["La;->ours()V"], [r[1] for r in result["only ours"]])
        self.assertIn("name unknown", result["only ours"][0][3])
        self.assertEqual(["La;->second()V"], [r[1] for r in result["only second reader"]])
        self.assertEqual(1, result["outside code"])

    def test_a_redaction_note_is_not_part_of_the_symbol(self):
        cbom = {"components": [{"name": "RSA-1024", "evidence": {"occurrences": [
            {"location": "classes.dex", "symbol": "La;->k()V <redacted: RSA 1024-bit private key>"}]}}]}
        self.assertEqual(["La;->k()V"], [r[1] for r in compare.compare([], cbom)["only ours"]])


if __name__ == "__main__":
    unittest.main()
