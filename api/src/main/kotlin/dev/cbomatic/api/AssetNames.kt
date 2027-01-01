package dev.cbomatic.api

import java.util.Locale

/**
 * Display names of assets: the Table 9 `Name` cell (A.7) and the CycloneDX component `name` (A.8). Filled once into
 * [Asset.name] by the merger so that every output prints the same name (P17 open point, owner 20 Dec 2026). Not
 * sanitised: writers sanitise for their target.
 */
public object AssetNames {
    private const val PIN_SHOWN_CHARS = 8
    private const val GROUPS_SHOWN = 10
    private const val GROUP_CHARS = 40
    private const val RUNTIME = "runtime"
    private const val HEX16 = 16
    private const val KEY = "key"
    private const val PRIVATE_KEY = "private-key"
    private const val PUBLIC_SUFFIX = "-public-key"
    private const val PRIVATE_SUFFIX = "-private-key"

    /**
     * The display name of an asset with [props]. A key needs [keyAlgorithmBase], the normaliser base token of its first
     * related algorithm asset (`RSA`, `EC`, …); without it a key is named `key`.
     */
    public fun of(props: CryptoProps, keyAlgorithmBase: String? = null): String = when (props) {
        is AlgorithmProps -> DisplayNames.algorithm(props.registryName, props.raw)
        is CertificateProps -> certificate(props)
        is KeyProps -> key(props, keyAlgorithmBase)
        is SecretKeyProps -> DisplayNames.secret(props.algorithm, props.secret.length)
        is KeyTemplateProps -> DisplayNames.keyTemplate(props.alias)
        is PinProps -> "pinned key ${props.alg}/${props.base64.take(PIN_SHOWN_CHARS)}…"
        is ProtocolProps -> protocol(props)
    }

    /**
     * `TLS`; with groups set in code, [GROUPS_SHOWN] of them, so the row is not read as the default one. Registry names
     * come first and every name is cut at [GROUP_CHARS] characters, so junk names cannot hide a hybrid group.
     */
    private fun protocol(p: ProtocolProps): String {
        val type = p.type.uppercase(Locale.ROOT)
        val groups = p.tlsGroups?.takeIf { it.isNotEmpty() } ?: return type
        // "runtime" is the analyzers' word for a list that is only known when the code runs.
        val shown = groups.sortedBy { !TlsGroups.isKnown(it) }.take(GROUPS_SHOWN)
            .joinToString(", ") { if (it == RUNTIME) "not determined" else cut(it) }
        val more = groups.size - GROUPS_SHOWN
        return "$type (groups set by the code: $shown${if (more > 0) " and $more more" else ""})"
    }

    private fun cut(name: String): String =
        if (name.length <= GROUP_CHARS) name else name.take(GROUP_CHARS).dropLastWhile { it.isHighSurrogate() } + "…"

    /** `apk-signer:<16 hex>` / `apk-upload-signer:<16 hex>` for signers; else subject CN; else the pin-db label. */
    private fun certificate(p: CertificateProps): String {
        val hex16 = p.sha256.lowercase(Locale.ROOT).take(HEX16)
        return when {
            CertRole.APK_SIGNER in p.roles -> "apk-signer:$hex16"
            CertRole.UPLOAD_KEY in p.roles -> "apk-upload-signer:$hex16"
            else -> p.subject?.let { commonName(it) } ?: p.pinDbLabel ?: DisplayNames.certificate(null, p.roles)
        }
    }

    private fun key(p: KeyProps, base: String?): String {
        if (base == null) return KEY
        val name = DisplayNames.key(base, p.size)
        return if (p.keyType == PRIVATE_KEY) name.removeSuffix(PUBLIC_SUFFIX) + PRIVATE_SUFFIX else name
    }

    /** The first `CN` (or `2.5.4.3`) value of an RFC 4514 name, unescaped; null if absent or empty. */
    public fun commonName(rfc4514: String): String? {
        for (rdn in splitUnescaped(rfc4514, setOf(',', '+'))) {
            val eq = rdn.indexOf('=')
            if (eq <= 0) continue
            val type = rdn.substring(0, eq).trim()
            if (type.equals("CN", ignoreCase = true) || type == "2.5.4.3") {
                return unescape(rdn.substring(eq + 1).trim()).ifEmpty { null }
            }
        }
        return null
    }

    private fun splitUnescaped(s: String, separators: Set<Char>): List<String> {
        val parts = mutableListOf<String>()
        val cur = StringBuilder()
        var i = 0
        while (i < s.length) {
            val c = s[i]
            if (c == '\\' && i + 1 < s.length) {
                cur.append(c).append(s[i + 1])
                i += 2
                continue
            }
            if (c in separators) {
                parts += cur.toString()
                cur.clear()
            } else {
                cur.append(c)
            }
            i++
        }
        parts += cur.toString()
        return parts
    }

    private fun unescape(v: String): String {
        val sb = StringBuilder(v.length)
        var i = 0
        while (i < v.length) {
            val c = v[i]
            if (c == '\\' && i + 1 < v.length) {
                sb.append(v[i + 1])
                i += 2
            } else {
                sb.append(c)
                i++
            }
        }
        return sb.toString()
    }
}
