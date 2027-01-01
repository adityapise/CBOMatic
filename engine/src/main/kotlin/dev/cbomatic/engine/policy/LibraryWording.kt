package dev.cbomatic.engine.policy

/**
 * Sentences of the bundled rule pack that are false for an AAR or JAR ("the app asks…"), and what is said instead
 * (A03a). Keyed by the exact app sentence: an app scan and a custom pack's own sentences stay as they are.
 */
public object LibraryWording {
    public val sentences: Map<String, String> = mapOf(
        "The Crypto provider was removed in Android 9 (API 28), so this call throws NoSuchProviderException on every device the app supports." to
            "The Crypto provider was removed in Android 9 (API 28), so this call throws NoSuchProviderException on Android 9 and later.",
        "The app explicitly asks for a TLS/SSL version below TLS 1.2." to
            "This library explicitly asks for a TLS/SSL version below TLS 1.2.",
        "Remove the trust-all TrustManager and use the platform default, or pin your own keys in the Network Security Config." to
            "Remove the trust-all TrustManager and use the platform default. Pins in a Network Security Config are set by the app that uses this library.",
        "Self-signature of a self-signed trust anchor or APK signer certificate; nothing relies on it." to
            "Self-signature of a self-signed trust anchor; nothing relies on it.",
        "A private key is shipped inside the app, where anyone can extract it." to
            "A private key is shipped inside this library, where anyone who has the library can extract it.",
        "Remove the private key from the app, replace the key pair, and keep private keys on the server or in the Android Keystore." to
            "Remove the private key from the library, replace the key pair, and keep private keys on the server or in the Android Keystore.",
        "Hard-coded symmetric key: anyone with the APK can extract it." to
            "Hard-coded symmetric key: anyone with this library, or an app built with it, can extract it.",
        "The pin set has only one pin, so a key change on the server breaks the app." to
            "The pin set has only one pin, so a key change on the server breaks the connection.",
        "A value declared in the supplement differs from the value found in the APK." to
            "A value declared in the supplement differs from the value found in the library.",
        "Correct the supplement or the app so the declared and observed values agree." to
            "Correct the supplement or the library so the declared and observed values agree.",
        "The app pins (or trusts only) a public ECDSA P-256 CA key. Chrome stops trusting P-256 CA keys in chains that lead to a Chrome Root Store root from 2027-03-15, so public CAs are re-issuing under other keys. Google plans the same for Android's public CAs shortly after. When your server certificate is replaced, this pin will fail and " +
            "the app will not connect." to
            "This library pins (or trusts only) a public ECDSA P-256 CA key. Chrome stops trusting P-256 CA keys in chains that lead to a Chrome Root Store root from 2027-03-15, so public CAs are re-issuing under other keys. Google plans the same for Android's public CAs shortly after. When your server certificate is replaced, this pin will fail and " +
            "the app that uses this library will not connect.",
    )

    public fun apply(pack: LoadedPack): LoadedPack = pack.copy(
        pack = pack.pack.copy(
            rules = pack.pack.rules.map { r ->
                r.copy(message = r.message?.let { sentences[it] ?: it }, whatToDo = r.whatToDo?.let { sentences[it] ?: it })
            },
        ),
    )
}
