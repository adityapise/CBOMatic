// The provider and the spies of Truth.java, in a package of their own: a package that holds a Provider counts as a crypto
// library for the scanner, which then keeps quiet about some calls of the cases.
package spy;

import java.security.*;
import java.security.interfaces.RSAKey;
import java.security.spec.*;
import javax.crypto.*;

public final class Spy {
    /** The first frame of a case class, or null when the request is not from a case. */
    static String caller() {
        for (StackTraceElement e : new Throwable().getStackTrace()) {
            String c = e.getClassName();
            if (c.startsWith("t.") && !c.startsWith("t.Truth")) return c.substring(2) + "." + e.getMethodName();
        }
        return null;
    }

    public static String last = "";

    static void log(String line) {
        if (!line.equals(last)) System.out.println("  " + line);
        last = line;
    }

    public static final class Log extends Provider {
        public Log() { super("LOG", 1.0, "log"); }

        @Override public Service getService(String type, String name) {
            if (!name.toUpperCase().contains("RSA")) return null;
            String at = caller();
            if (at == null) return null;
            if (type.equals("KeyPairGenerator")) {
                log("getInstance " + type + " " + name + " in " + at);
                return new Service(this, type, name, "x", null, null) {
                    @Override public Object newInstance(Object p) { return new Generator(name); }
                };
            }
            if (type.equals("Cipher")) {
                log("getInstance " + type + " " + name + " in " + at);
                return new Service(this, type, name, "x", null, null) {
                    @Override public Object newInstance(Object p) { return new LogCipher(name); }
                };
            }
            if (type.equals("Signature") || type.equals("KeyFactory")) log("getInstance " + type + " " + name + " in " + at);
            return null; // the real provider answers
        }
    }

    /** The provider the app would have got without this log. */
    static Provider real(String type, String name) {
        for (Provider p : Security.getProviders()) {
            if (!p.getName().equals("LOG") && p.getService(type, name) != null) return p;
        }
        throw new IllegalStateException("no provider for " + type + " " + name);
    }

    static final class Generator extends KeyPairGeneratorSpi {
        private final KeyPairGenerator real;
        Generator(String name) {
            try { real = KeyPairGenerator.getInstance(name, real("KeyPairGenerator", name)); }
            catch (Exception e) { throw new RuntimeException(e); }
        }
        @Override public void initialize(int size, SecureRandom random) {
            log("initialize " + size);
            real.initialize(size);
        }
        @Override public void initialize(AlgorithmParameterSpec spec, SecureRandom random) throws InvalidAlgorithmParameterException {
            log("initialize " + spec.getClass().getSimpleName());
            real.initialize(spec);
        }
        @Override public KeyPair generateKeyPair() {
            KeyPair pair = real.generateKeyPair();
            last = "";
            log("made " + ((RSAKey) pair.getPublic()).getModulus().bitLength() + " by " + real.getProvider().getName());
            return pair;
        }
    }

    static final class LogCipher extends CipherSpi {
        private final String name;
        private Cipher real;
        LogCipher(String name) { this.name = name; }

        private void start(int mode, Key key, AlgorithmParameterSpec spec, AlgorithmParameters params, SecureRandom random)
                throws InvalidKeyException, InvalidAlgorithmParameterException {
            String size = key instanceof RSAKey ? Integer.toString(((RSAKey) key).getModulus().bitLength()) : "?";
            String kind = key instanceof PrivateKey ? "private" : key instanceof PublicKey ? "public" : "other";
            last = "";
            log("init mode=" + mode + " key=" + kind + " size=" + size);
            try {
                real = Cipher.getInstance(name, firstFor(name));
            } catch (GeneralSecurityException e) {
                throw new InvalidKeyException(e);
            }
            if (spec != null) real.init(mode, key, spec, random);
            else if (params != null) real.init(mode, key, params, random);
            else real.init(mode, key, random);
        }

        private static Provider firstFor(String name) throws GeneralSecurityException {
            for (Provider p : Security.getProviders()) {
                if (p.getName().equals("LOG")) continue;
                try { Cipher.getInstance(name, p); return p; }
                catch (NoSuchAlgorithmException | NoSuchPaddingException e) { /* try the next provider */ }
            }
            throw new NoSuchAlgorithmException(name);
        }

        @Override protected void engineSetMode(String mode) { }
        @Override protected void engineSetPadding(String padding) { }
        @Override protected int engineGetBlockSize() { return real == null ? 0 : real.getBlockSize(); }
        @Override protected int engineGetOutputSize(int n) { return real.getOutputSize(n); }
        @Override protected byte[] engineGetIV() { return real == null ? null : real.getIV(); }
        @Override protected AlgorithmParameters engineGetParameters() { return real == null ? null : real.getParameters(); }
        @Override protected void engineInit(int mode, Key key, SecureRandom random) throws InvalidKeyException {
            try { start(mode, key, null, null, random); }
            catch (InvalidAlgorithmParameterException e) { throw new InvalidKeyException(e); }
        }
        @Override protected void engineInit(int mode, Key key, AlgorithmParameterSpec spec, SecureRandom random)
                throws InvalidKeyException, InvalidAlgorithmParameterException { start(mode, key, spec, null, random); }
        @Override protected void engineInit(int mode, Key key, AlgorithmParameters params, SecureRandom random)
                throws InvalidKeyException, InvalidAlgorithmParameterException { start(mode, key, null, params, random); }
        @Override protected byte[] engineUpdate(byte[] in, int at, int n) { return real.update(in, at, n); }
        @Override protected int engineUpdate(byte[] in, int at, int n, byte[] out, int to) throws ShortBufferException {
            return real.update(in, at, n, out, to);
        }
        @Override protected byte[] engineDoFinal(byte[] in, int at, int n) throws IllegalBlockSizeException, BadPaddingException {
            return in == null ? real.doFinal() : real.doFinal(in, at, n);
        }
        @Override protected int engineDoFinal(byte[] in, int at, int n, byte[] out, int to)
                throws IllegalBlockSizeException, BadPaddingException, ShortBufferException {
            return in == null ? real.doFinal(out, to) : real.doFinal(in, at, n, out, to);
        }
    }
}
