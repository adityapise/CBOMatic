// Cases with known behaviour. The scan reads this DEX; the device run logs what Android really does.
// Build and run: run.py. A10 to A12 need AndroidKeyStore, which app_process does not have.
package t;

import java.math.BigInteger;
import java.security.*;
import java.security.spec.*;
import javax.crypto.*;
import spy.Spy;
import android.security.keystore.*;
import android.util.Base64;

public class Truth {
    interface Case { void run() throws Exception; }

    static void run(String name, Case c) {
        System.out.println("CASE " + name);
        Spy.last = "";
        try { c.run(); }
        catch (Throwable e) { System.out.println("  failed " + e.getClass().getSimpleName()); }
    }

    static void skip(String name) { System.out.println("CASE " + name); System.out.println("  SKIPPED needs AndroidKeyStore"); }

    public static void main(String[] args) throws Exception {
        // Made before the log provider is added, so these requests are not logged.
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(2048);
        KeyPair pair = g.generateKeyPair();
        PublicKey pub = pair.getPublic();
        PrivateKey priv = pair.getPrivate();
        byte[] small = {1, 2, 3};
        Cipher enc = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        enc.init(1, pub);
        byte[] sealed = enc.doFinal(small);
        byte[] block = new byte[256];
        block[255] = 2;
        Security.insertProviderAt(new Spy.Log(), 1);

        run("A01", () -> new A01_Plain1024().f());
        run("A02", () -> { new A02_Then4096().f(false); new A02_Then4096().f(true); });
        run("A03", () -> { new A03_2048ThenIf1024().f(false); new A03_2048ThenIf1024().f(true); });
        run("A04", () -> new A04_Overwrite().f());
        run("A05", () -> { new A05_Ternary().f(true); new A05_Ternary().f(false); });
        run("A06", () -> new A06_Param().g());
        run("A07", () -> new A07_NoInit().f());
        run("A08", () -> new A08_NeverUsed().f());
        run("A09", () -> { A09_Field a = new A09_Field(); a.f(); a.g(); });
        skip("A10");
        skip("A11");
        skip("A12");
        run("B01", () -> new B01_DecryptOnly().f(priv, sealed));
        run("B02", () -> new B02_Encrypt().f(pub, small));
        run("B03", () -> new B03_SignByPrivate().f(priv, small));
        run("B04", () -> new B04_ModeParam().f(1, pub, small));
        run("B05", () -> new B05_InitElsewhere().g(pub, small));
        run("B06", () -> new B06_Raw_PssVerify().f(pub, block));
        run("B07", () -> new B07_RawEncrypt().f(pub, block));
        run("B08", () -> new B08_Bare().f(pub, small));
        run("B09", () -> new B09_Oaep().f(pub, small));
        run("B10", () -> new B10_Sig().f(pub, new byte[256]));
        run("C01", () -> new C01_BigInt1024().f());
        run("C02", () -> new C02_Spki1024().f());
        run("C03", () -> new C03_UseSpki().f(small));
        run("C04", () -> new C04_Bare().f(new X509EncodedKeySpec(pub.getEncoded())));
        run("C05", () -> new C05_SpecNameFromCaller().f("RSA",
                new RSAPublicKeySpec(((java.security.interfaces.RSAPublicKey) pub).getModulus(), BigInteger.valueOf(65537))));
        run("D01", () -> { new D01_StringOnly().f(); new D01_StringOnly().g(); });
        run("D02", () -> new D02_Dead().f());
        run("E01", () -> new E01_LogOnlyJwt().f());
    }
}

class A01_Plain1024 { KeyPair f() throws Exception { KeyPairGenerator k=KeyPairGenerator.getInstance("RSA"); k.initialize(1024); return k.generateKeyPair(); } }
class A02_Then4096 { KeyPair f(boolean b) throws Exception { KeyPairGenerator k=KeyPairGenerator.getInstance("RSA"); k.initialize(1024); if(b)k.initialize(4096); return k.generateKeyPair(); } }
class A03_2048ThenIf1024 { KeyPair f(boolean b) throws Exception { KeyPairGenerator k=KeyPairGenerator.getInstance("RSA"); k.initialize(2048); if(b)k.initialize(1024); return k.generateKeyPair(); } }
class A04_Overwrite { KeyPair f() throws Exception { KeyPairGenerator k=KeyPairGenerator.getInstance("RSA"); k.initialize(1024); k.initialize(3072); return k.generateKeyPair(); } }
class A05_Ternary { KeyPair f(boolean b) throws Exception { KeyPairGenerator k=KeyPairGenerator.getInstance("RSA"); k.initialize(b?1024:2048); return k.generateKeyPair(); } }
class A06_Param { KeyPair f(int n) throws Exception { KeyPairGenerator k=KeyPairGenerator.getInstance("RSA"); k.initialize(n); return k.generateKeyPair(); } KeyPair g() throws Exception { return f(1024);} }
class A07_NoInit { KeyPair f() throws Exception { return KeyPairGenerator.getInstance("RSA").generateKeyPair(); } }
class A08_NeverUsed { void f() throws Exception { KeyPairGenerator k=KeyPairGenerator.getInstance("RSA"); k.initialize(1024); } }
class A09_Field { KeyPairGenerator k; void f() throws Exception { k=KeyPairGenerator.getInstance("RSA"); } KeyPair g(){ k.initialize(1024); return k.generateKeyPair(); } }
class A10_KsDefault { KeyPair f() throws Exception { KeyPairGenerator k=KeyPairGenerator.getInstance("RSA","AndroidKeyStore"); k.initialize(new KeyGenParameterSpec.Builder("a",4).setDigests("SHA-256").build()); return k.generateKeyPair(); } }
class A11_Ks1024 { KeyPair f() throws Exception { KeyPairGenerator k=KeyPairGenerator.getInstance("RSA","AndroidKeyStore"); k.initialize(new KeyGenParameterSpec.Builder("a",4).setKeySize(1024).build()); return k.generateKeyPair(); } }
class A12_OldKs1024 { KeyPair f(android.content.Context c) throws Exception { KeyPairGenerator k=KeyPairGenerator.getInstance("RSA","AndroidKeyStore"); k.initialize(new android.security.KeyPairGeneratorSpec.Builder(c).setAlias("x").setKeySize(1024).build()); return k.generateKeyPair(); } }
class B01_DecryptOnly { byte[] f(PrivateKey k,byte[] d) throws Exception { Cipher c=Cipher.getInstance("RSA/ECB/PKCS1Padding"); c.init(2,k); return c.doFinal(d);} }
class B02_Encrypt { byte[] f(PublicKey k,byte[] d) throws Exception { Cipher c=Cipher.getInstance("RSA/ECB/PKCS1Padding"); c.init(1,k); return c.doFinal(d);} }
class B03_SignByPrivate { byte[] f(PrivateKey k,byte[] d) throws Exception { Cipher c=Cipher.getInstance("RSA/ECB/PKCS1Padding"); c.init(1,k); return c.doFinal(d);} }
class B04_ModeParam { byte[] f(int m,PublicKey k,byte[] d) throws Exception { Cipher c=Cipher.getInstance("RSA/ECB/PKCS1Padding"); c.init(m,k); return c.doFinal(d);} }
class B05_InitElsewhere { Cipher f() throws Exception { return Cipher.getInstance("RSA/ECB/PKCS1Padding"); } byte[] g(PublicKey k,byte[] d) throws Exception { Cipher c=f(); c.init(1,k); return c.doFinal(d);} }
class B06_Raw_PssVerify { byte[] f(PublicKey k,byte[] d) throws Exception { Cipher c=Cipher.getInstance("RSA/ECB/NOPADDING"); c.init(2,k); return c.doFinal(d);} }
class B07_RawEncrypt { byte[] f(PublicKey k,byte[] d) throws Exception { Cipher c=Cipher.getInstance("RSA/ECB/NoPadding"); c.init(1,k); return c.doFinal(d);} }
class B08_Bare { byte[] f(PublicKey k,byte[] d) throws Exception { Cipher c=Cipher.getInstance("RSA"); c.init(1,k); return c.doFinal(d);} }
class B09_Oaep { byte[] f(PublicKey k,byte[] d) throws Exception { Cipher c=Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding"); c.init(1,k); return c.doFinal(d);} }
class B10_Sig { boolean f(PublicKey k,byte[] d) throws Exception { Signature c=Signature.getInstance("SHA256withRSA"); c.initVerify(k); return c.verify(d);} }
class C01_BigInt1024 { PublicKey f() throws Exception { return KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(new BigInteger(MOD,16), new BigInteger("65537"))); }
 static final String MOD="B22FE4E2794C3F5029406BB02004C6D7D95A01401128478E00298B689EC0196604D22196E9A862DF66F62AB9483AFF62FD5C6858757C4833F846AB53BC16DC93261CB7CD1AF63CF87104CF3043FEA4508F9BF3D2C013C3ACA32E4CF0BCF38DF1CC2189EBA5ABA48183D7F1AF134A7B8AEE484B1C30B2816AA41876564D57EA77"; }
class C02_Spki1024 { PublicKey f() throws Exception { return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(Base64.decode("MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCyL+TieUw/UClAa7AgBMbX2VoBQBEoR44AKYtonsAZZgTSIZbpqGLfZvYquUg6/2L9XGhYdXxIM/hGq1O8FtyTJhy3zRr2PPhxBM8wQ/6kUI+b89LAE8Osoy5M8LzzjfHMIYnrpaukgYPX8a8TSnuK7khLHDCygWqkGHZWTVfqdwIDAQAB",0))); } }
class C03_UseSpki { byte[] f(byte[] d) throws Exception { PublicKey k=KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(Base64.decode("MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCyL+TieUw/UClAa7AgBMbX2VoBQBEoR44AKYtonsAZZgTSIZbpqGLfZvYquUg6/2L9XGhYdXxIM/hGq1O8FtyTJhy3zRr2PPhxBM8wQ/6kUI+b89LAE8Osoy5M8LzzjfHMIYnrpaukgYPX8a8TSnuK7khLHDCygWqkGHZWTVfqdwIDAQAB",0))); Cipher c=Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding"); c.init(1,k); return c.doFinal(d);} }
class C04_Bare { PublicKey f(KeySpec s) throws Exception { return KeyFactory.getInstance("RSA").generatePublic(s);} }
/** As in libraries that merge algorithms: the spec says RSA, the factory name comes from the caller. */
class C05_SpecNameFromCaller { PublicKey f(String n, RSAPublicKeySpec s) throws Exception {
    return KeyFactory.getInstance(n).generatePublic(new RSAPublicKeySpec(s.getModulus(), s.getPublicExponent()));} }
class D01_StringOnly { String f(){ return "RSA/ECB/PKCS1Padding"; } String g(){ return "RSA-1024 is insecure"; } }
class D02_Dead { void f() throws Exception { if(false){} } private static void never() throws Exception { KeyPairGenerator k=KeyPairGenerator.getInstance("RSA"); k.initialize(512); k.generateKeyPair(); } }
class E01_LogOnlyJwt { String f(){ return "RS256"; } }
