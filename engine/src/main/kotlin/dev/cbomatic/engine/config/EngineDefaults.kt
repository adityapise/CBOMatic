package dev.cbomatic.engine.config

import dev.cbomatic.api.Budgets
import dev.cbomatic.api.CbomaticInternalException
import dev.cbomatic.api.Limits
import dev.cbomatic.api.ObjectLimits
import dev.cbomatic.api.AlgFlag
import dev.cbomatic.api.AndroidDefaults
import dev.cbomatic.api.CipherDefault
import dev.cbomatic.api.CoverageThresholds
import dev.cbomatic.api.LibraryThresholds
import dev.cbomatic.api.NscDefaults
import dev.cbomatic.api.PlatformTlsRange
import dev.cbomatic.api.Thresholds
import dev.cbomatic.engine.runner.UsageException

/** How a setting's value is written (A.6 value syntax). */
public enum class ValueKind { SIZE, COUNT, RATIO }

/** Where a setting lives in `defaults.yaml` and how it is named in `nonDefaultOptions`. */
public enum class Section(public val yamlKey: String, public val optionPrefix: String) {
    LIMIT("limits", ""),
    BUDGET("budgets", "budget."),
    OBJECT("objectLimits", "object."),
}

/** One tunable number; [fixed] ones cannot be changed in v0.1 (§4.7). */
public data class SettingKey(val section: Section, val key: String, val kind: ValueKind, val fixed: Boolean = false) {
    /** `max-dex`, `budget.findings-per-scan`, `object.diagnostics-total`. */
    val optionName: String get() = section.optionPrefix + key
}

/** Limits, budgets and object limits of one run, plus the sorted `name=value` list of values that differ from the defaults. */
public data class EngineSettings(
    val limits: Limits,
    val budgets: Budgets,
    val objectLimits: ObjectLimits,
    val nonDefaultOptions: List<String>,
    val thresholds: Thresholds,
)

/**
 * Loads limits, budgets and object limits from the bundled `defaults.yaml` (no numbers in code, Appendix I #25) and
 * applies overrides. Every override that differs from the default goes into `nonDefaultOptions` as `name=value`
 * with the value in canonical form (owner decision P03b).
 */
public class EngineDefaults private constructor(private val values: Map<SettingKey, Long>, private val thresholds: Thresholds) {
    /** The default value of [key]. */
    public operator fun get(key: SettingKey): Long = values.getValue(key)

    /** Applies [overrides] (option name → value text); unknown names, bad values and fixed settings → `CBM-E012`. */
    public fun settings(overrides: Map<String, String> = emptyMap()): EngineSettings {
        val byName = KEYS.associateBy { it.optionName }
        val effective = values.toMutableMap()
        val changed = sortedSetOf<String>()
        for ((name, text) in overrides) {
            val key = byName[name] ?: throw UsageException("CBM-E012", "unknown option $name")
            if (key.fixed) throw UsageException("CBM-E012", "$name is fixed in v0.1")
            val v = parse(key, text.trim()) ?: throw UsageException("CBM-E012", "bad value for $name")
            effective[key] = v
            if (v != values.getValue(key)) changed += "$name=${format(key.kind, v)}"
        }
        return build(effective, changed.toList(), thresholds)
    }

    public companion object {
        public const val RESOURCE: String = "/cbomatic/defaults.yaml"

        private fun l(k: String, kind: ValueKind, fixed: Boolean = false) = SettingKey(Section.LIMIT, k, kind, fixed)
        private fun b(k: String, kind: ValueKind) = SettingKey(Section.BUDGET, k, kind)
        private fun o(k: String) = SettingKey(Section.OBJECT, k, ValueKind.COUNT)

        private val MAX_INFLATED = l("max-inflated", ValueKind.SIZE)
        private val MAX_ENTRY = l("max-entry", ValueKind.SIZE)
        private val MAX_DEX = l("max-dex", ValueKind.SIZE)
        private val MAX_RATIO = l("max-ratio", ValueKind.RATIO)
        private val MAX_ENTRIES = l("max-entries", ValueKind.COUNT)
        private val MAX_DEPTH = l("max-depth", ValueKind.COUNT)
        private val MAX_PB = l("max-pb-messages", ValueKind.COUNT)
        private val MAX_POOL = l("max-pool-strings", ValueKind.COUNT)
        private val EQUAL_PAIRS = l("max-equal-string-pairs", ValueKind.COUNT, fixed = true)
        private val TABLE_ENTRIES = l("max-table-entries", ValueKind.COUNT, fixed = true)
        private val CERT_BYTES = l("max-cert-bytes", ValueKind.SIZE, fixed = true)
        private val CERT_EXT = l("max-cert-extensions", ValueKind.COUNT, fixed = true)
        private val RSA_BITS = l("max-rsa-modulus-bits", ValueKind.COUNT, fixed = true)
        private val RSA_EXP = l("max-rsa-public-exponent", ValueKind.COUNT, fixed = true)
        private val DEX_INSN = b("dex-instructions-per-unit", ValueKind.COUNT)
        private val CONST_STEPS = b("const-steps-per-method", ValueKind.COUNT)
        private val FIXPOINT = b("fixpoint-passes-per-method", ValueKind.COUNT)
        private val ASN1_OBJ = b("asn1-nodes-per-object", ValueKind.COUNT)
        private val ASN1_UNIT = b("asn1-nodes-per-unit", ValueKind.COUNT)
        private val MATERIAL = b("material-bytes-per-entry", ValueKind.SIZE)
        private val FINDINGS = b("findings-per-scan", ValueKind.COUNT)
        private val ELF = b("elf-load-bytes-per-elf", ValueKind.SIZE)
        private val TRUST = b("trust-manager-instructions-per-method", ValueKind.COUNT)
        private val SPOOL = b("spool-bytes-total", ValueKind.SIZE)
        private val UNIT_MEMORY = b("unit-memory-factor", ValueKind.COUNT)
        private val RAW_PER_UNIT = o("raw-findings-per-unit")
        private val OCC = o("occurrences-per-asset")
        private val ASSETS = o("assets-per-inventory")
        private val COMPONENTS = o("components-per-inventory")
        private val CERTS = o("certificates-per-entry")
        private val NESTED = o("nested-archives-total")
        private val DIAGS = o("diagnostics-total")

        /** Every setting, in `defaults.yaml` order. */
        public val KEYS: List<SettingKey> = listOf(
            MAX_INFLATED, MAX_ENTRY, MAX_DEX, MAX_RATIO, MAX_ENTRIES, MAX_DEPTH, MAX_PB, MAX_POOL, EQUAL_PAIRS, TABLE_ENTRIES, CERT_BYTES, CERT_EXT, RSA_BITS, RSA_EXP,
            DEX_INSN, CONST_STEPS, FIXPOINT, ASN1_OBJ, ASN1_UNIT, MATERIAL, FINDINGS, ELF, TRUST, SPOOL, UNIT_MEMORY,
            RAW_PER_UNIT, OCC, ASSETS, COMPONENTS, CERTS, NESTED, DIAGS,
        )

        /** The bundled defaults. A broken bundled file is a bug: `CBM-E000`. */
        public fun bundled(): EngineDefaults {
            val bytes = EngineDefaults::class.java.getResourceAsStream(RESOURCE)?.use { it.readBytes() }
                ?: throw CbomaticInternalException("CBM-E000", "defaults.yaml missing")
            return fromYaml(bytes)
        }

        /** Parses a defaults file: every key present, no unknown key, every value valid; otherwise `CBM-E000`. */
        public fun fromYaml(bytes: ByteArray): EngineDefaults {
            val root = try {
                SafeYaml.load(bytes, "defaults.yaml")
            } catch (e: YamlRuleException) {
                throw CbomaticInternalException("CBM-E000", "defaults.yaml ${e.message}")
            }
            if (root !is YamlValue.Map) bad("$", "not a map")
            val values = mutableMapOf<SettingKey, Long>()
            for (section in Section.entries) {
                val m = root.entries[section.yamlKey] as? YamlValue.Map ?: bad("$.${section.yamlKey}", "missing section")
                val keys = KEYS.filter { it.section == section }
                (m.entries.keys - keys.map { it.key }.toSet()).firstOrNull()?.let { bad("$.${section.yamlKey}.$it", "unknown key") }
                for (k in keys) {
                    val s = m.entries[k.key] as? YamlValue.Scalar ?: bad("$.${section.yamlKey}.${k.key}", "missing")
                    values[k] = parse(k, s.text) ?: bad("$.${section.yamlKey}.${k.key}", "bad value")
                }
            }
            val android = androidDefaults(root.entries[ANDROID] as? YamlValue.Map ?: bad("$.$ANDROID", "missing section"))
            val nsc = nscDefaults(root.entries[NSC] as? YamlValue.Map ?: bad("$.$NSC", "missing section"))
            val coverage = coverage(root.entries[COVERAGE] as? YamlValue.Map ?: bad("$.$COVERAGE", "missing section"))
            val library = library(root.entries[LIBRARY] as? YamlValue.Map ?: bad("$.$LIBRARY", "missing section"))
            val t = root.entries[THRESHOLDS] as? YamlValue.Map ?: bad("$.$THRESHOLDS", "missing section")
            return EngineDefaults(values, thresholds(t, android, nsc, coverage, library))
        }

        private const val COVERAGE = "coverage"
        private const val FULL_SHARE_BP = 10_000L
        private const val MAX_PERCENT = 100
        private const val MAX_BYTE_ENTROPY_BITS = 8.0
        private val COVERAGE_KEYS = listOf(
            "code-share-minimal-below-bp", "code-share-reduced-below-bp", "protector-min-called", "manifest-missing-minimal-above-bp",
            "high-entropy-asset-min-bytes",
            "high-entropy-window-bytes", "high-entropy-asset-bits", "obf-string-min-length", "obf-string-entropy-bits",
            "obf-string-share-percent", "obf-decryptor-min-sites", "obf-decryptor-share-percent", "obf-reflection-per-thousand-methods",
        )

        /** A.15 coverage numbers: every key present and in range (shares as basis points and percent; entropy as bits). */
        private fun coverage(m: YamlValue.Map): CoverageThresholds {
            val p = "$.$COVERAGE"
            (m.entries.keys - COVERAGE_KEYS.toSet()).firstOrNull()?.let { bad("$p.$it", "unknown key") }
            fun text(k: String) = (m.entries[k] as? YamlValue.Scalar ?: bad("$p.$k", "missing")).text
            fun count(k: String, max: Long = Int.MAX_VALUE.toLong()) = text(k).toLongOrNull()?.takeIf { it in 1..max } ?: bad("$p.$k", "bad value")
            fun size(k: String) = parse(SettingKey(Section.LIMIT, k, ValueKind.SIZE), text(k)) ?: bad("$p.$k", "bad value")
            fun bits(k: String, max: Double) = text(k).toDoubleOrNull()?.takeIf { it > 0 && it <= max } ?: bad("$p.$k", "bad value")
            val minimal = count("code-share-minimal-below-bp", FULL_SHARE_BP)
            val reduced = count("code-share-reduced-below-bp", FULL_SHARE_BP)
            if (minimal > reduced) bad("$p.code-share-minimal-below-bp", "must not exceed code-share-reduced-below-bp")
            val window = size("high-entropy-window-bytes").takeIf { it <= Int.MAX_VALUE } ?: bad("$p.high-entropy-window-bytes", "bad value")
            return CoverageThresholds(
                codeShareMinimalBelowBp = minimal,
                codeShareReducedBelowBp = reduced,
                protectorMinCalled = count("protector-min-called").toInt(),
                manifestMissingMinimalAboveBp = count("manifest-missing-minimal-above-bp", FULL_SHARE_BP),
                highEntropyAssetMinBytes = size("high-entropy-asset-min-bytes"),
                highEntropyWindowBytes = window.toInt(),
                highEntropyAssetBits = bits("high-entropy-asset-bits", MAX_BYTE_ENTROPY_BITS),
                obfStringMinLength = count("obf-string-min-length").toInt(),
                obfStringEntropyBits = bits("obf-string-entropy-bits", MAX_ENTROPY_BITS),
                obfStringSharePercent = count("obf-string-share-percent", MAX_PERCENT.toLong()).toInt(),
                obfDecryptorMinSites = count("obf-decryptor-min-sites").toInt(),
                obfDecryptorSharePercent = count("obf-decryptor-share-percent", MAX_PERCENT.toLong()).toInt(),
                obfReflectionPerThousandMethods = count("obf-reflection-per-thousand-methods").toInt(),
            )
        }

        private const val LIBRARY = "library"
        private val LIBRARY_KEYS = listOf("min-api", "retries", "runs", "input-factor", "class-bytes-per-jar")

        private fun library(m: YamlValue.Map): LibraryThresholds {
            val p = "$.$LIBRARY"
            (m.entries.keys - LIBRARY_KEYS.toSet()).firstOrNull()?.let { bad("$p.$it", "unknown key") }
            fun text(k: String) = (m.entries[k] as? YamlValue.Scalar ?: bad("$p.$k", "missing")).text
            fun int(k: String, min: Int) = text(k).toIntOrNull()?.takeIf { it >= min } ?: bad("$p.$k", "bad value")
            val bytes = parse(SettingKey(Section.LIMIT, "class-bytes-per-jar", ValueKind.SIZE), text("class-bytes-per-jar"))
                ?: bad("$p.class-bytes-per-jar", "bad value")
            return LibraryThresholds(int("min-api", 1), int("retries", 0), int("runs", 1), int("input-factor", 1), bytes)
        }

        private const val THRESHOLDS = "thresholds"
        private const val ENTROPY = "string-high-entropy-bits"
        private const val MIN_LENGTH = "string-stats-min-length"

        private const val ANDROID = "androidDefaults"
        private const val SAME_AS_OAEP = "same-as-oaep"

        private fun androidDefaults(m: YamlValue.Map): AndroidDefaults {
            val p = "$.$ANDROID"
            (m.entries.keys - setOf("cipher", "oaep-mgf1", "keystore-key-size")).firstOrNull()?.let { bad("$p.$it", "unknown key") }
            fun map(v: YamlValue?, at: String) = v as? YamlValue.Map ?: bad(at, "missing")
            fun scalar(v: YamlValue?, at: String) = (v as? YamlValue.Scalar ?: bad(at, "missing")).text
            val cipher = map(m.entries["cipher"], "$p.cipher").entries.map { (name, v) ->
                val at = "$p.cipher.$name"
                val e = map(v, at)
                (e.entries.keys - setOf("mode", "padding", "flag")).firstOrNull()?.let { bad("$at.$it", "unknown key") }
                val flag = AlgFlag.entries.firstOrNull { it.name == scalar(e.entries["flag"], "$at.flag") } ?: bad("$at.flag", "bad value")
                name.uppercase() to CipherDefault(scalar(e.entries["mode"], "$at.mode"), scalar(e.entries["padding"], "$at.padding"), flag)
            }.toMap().toSortedMap()
            val mgf = scalar(m.entries["oaep-mgf1"], "$p.oaep-mgf1")
            if (mgf != SAME_AS_OAEP && mgf != "sha-1") bad("$p.oaep-mgf1", "bad value")
            val sizes = map(m.entries["keystore-key-size"], "$p.keystore-key-size").entries.map { (k, v) ->
                k.uppercase() to (scalar(v, "$p.keystore-key-size.$k").toIntOrNull()?.takeIf { it > 0 } ?: bad("$p.keystore-key-size.$k", "bad value"))
            }.toMap().toSortedMap()
            return AndroidDefaults(cipher, mgf == SAME_AS_OAEP, sizes)
        }

        private const val NSC = "nscDefaults"
        private val TLS_VERSIONS = listOf("TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3")

        /** A.19 `nscDefaults`: three SDK levels and contiguous `platformTls` ranges from API 24, the last open-ended. */
        private fun nscDefaults(m: YamlValue.Map): NscDefaults {
            val p = "$.$NSC"
            val keys = listOf("cleartextDefaultOffFromTargetSdk", "cleartextDefaultOffFromDeviceApi", "userCaDefaultOffFromTargetSdk", "usesCleartextIgnoredFromTargetSdk")
            (m.entries.keys - (keys + "platformTls").toSet()).firstOrNull()?.let { bad("$p.$it", "unknown key") }
            fun int(v: YamlValue?, at: String) = (v as? YamlValue.Scalar)?.text?.toIntOrNull()?.takeIf { it > 0 } ?: bad(at, "bad value")
            val (clearTarget, clearDevice, userCa, ignoredFrom) = keys.map { int(m.entries[it], "$p.$it") }
            val seq = m.entries["platformTls"] as? YamlValue.Seq ?: bad("$p.platformTls", "missing")
            val ranges = seq.items.mapIndexed { i, item ->
                val at = "$p.platformTls[$i]"
                val e = item as? YamlValue.Map ?: bad(at, "not a map")
                val known = setOf("fromApi", "toApi", "min", "max", "measured", "conscryptUpdatable")
                (e.entries.keys - known).firstOrNull()?.let { bad("$at.$it", "unknown key") }
                fun text(k: String) = (e.entries[k] as? YamlValue.Scalar ?: bad("$at.$k", "missing")).text
                fun bool(k: String, default: Boolean? = null) = when (e.entries[k]?.let { (it as? YamlValue.Scalar)?.text }) {
                    "true" -> true
                    "false" -> false
                    null -> default ?: bad("$at.$k", "missing")
                    else -> bad("$at.$k", "bad value")
                }
                val to = (e.entries["toApi"] as? YamlValue.Scalar ?: bad("$at.toApi", "missing")).let { s ->
                    if (s.text == "null" || s.tag.endsWith(":null")) null else s.text.toIntOrNull() ?: bad("$at.toApi", "bad value")
                }
                val min = text("min").takeIf { it in TLS_VERSIONS } ?: bad("$at.min", "bad value")
                val max = text("max").takeIf { it in TLS_VERSIONS } ?: bad("$at.max", "bad value")
                PlatformTlsRange(int(e.entries["fromApi"], "$at.fromApi"), to, min, max, bool("measured"), bool("conscryptUpdatable", false))
            }
            if (ranges.isEmpty() || ranges.last().toApi != null) bad("$p.platformTls", "last range must be open-ended")
            ranges.zipWithNext().forEachIndexed { i, (a, b) ->
                val end = a.toApi
                if (end == null || b.fromApi != end + 1) bad("$p.platformTls[${i + 1}]", "ranges not contiguous")
            }
            return NscDefaults(clearTarget, clearDevice, userCa, ignoredFrom, ranges)
        }

        private fun thresholds(m: YamlValue.Map, android: AndroidDefaults, nsc: NscDefaults, coverage: CoverageThresholds, library: LibraryThresholds): Thresholds {
            (m.entries.keys - setOf(ENTROPY, MIN_LENGTH)).firstOrNull()?.let { bad("$.$THRESHOLDS.$it", "unknown key") }
            fun text(k: String) = (m.entries[k] as? YamlValue.Scalar ?: bad("$.$THRESHOLDS.$k", "missing")).text
            val entropy = text(ENTROPY).toDoubleOrNull()?.takeIf { it > 0 && it <= MAX_ENTROPY_BITS } ?: bad("$.$THRESHOLDS.$ENTROPY", "bad value")
            val min = text(MIN_LENGTH).toIntOrNull()?.takeIf { it >= 1 } ?: bad("$.$THRESHOLDS.$MIN_LENGTH", "bad value")
            return Thresholds(entropy, min, android, nsc, coverage, library)
        }

        /** Shannon entropy per character cannot exceed 16 bits for UTF-16 text. */
        private const val MAX_ENTROPY_BITS = 16.0

        private fun bad(path: String, why: String): Nothing = throw CbomaticInternalException("CBM-E000", "defaults.yaml $path: $why")

        private val sizePattern = Regex("^([0-9]+)([kKmMgG])?$")
        private val countPattern = Regex("^[0-9]+$")
        private val ratioPattern = Regex("^([0-9]+)(:1)?$")

        /** A.6 value syntax; null if invalid, zero, or too large. */
        public fun parse(key: SettingKey, text: String): Long? {
            val v = try {
                when (key.kind) {
                    ValueKind.SIZE -> sizePattern.matchEntire(text)?.let { m ->
                        val shift = when (m.groupValues[2].lowercase()) {
                            "k" -> KILO_SHIFT
                            "m" -> MEGA_SHIFT
                            "g" -> GIGA_SHIFT
                            else -> 0
                        }
                        Math.multiplyExact(m.groupValues[1].toLong(), 1L shl shift)
                    }
                    ValueKind.COUNT -> if (countPattern.matches(text)) text.toLong() else null
                    ValueKind.RATIO -> ratioPattern.matchEntire(text)?.groupValues?.get(1)?.toLong()
                }
            } catch (_: NumberFormatException) {
                null
            } catch (_: ArithmeticException) {
                null
            }
            return v?.takeIf { it >= 1 && (key.section != Section.OBJECT || it <= Int.MAX_VALUE) && fitsField(key, it) }
        }

        /** Canonical text: sizes with the largest exact binary unit, others as plain numbers. */
        public fun format(kind: ValueKind, v: Long): String = when (kind) {
            ValueKind.SIZE -> when {
                v % (1L shl GIGA_SHIFT) == 0L -> "${v shr GIGA_SHIFT}g"
                v % (1L shl MEGA_SHIFT) == 0L -> "${v shr MEGA_SHIFT}m"
                v % (1L shl KILO_SHIFT) == 0L -> "${v shr KILO_SHIFT}k"
                else -> v.toString()
            }
            else -> v.toString()
        }

        private val intKeys: Set<String> = setOf(
            "max-ratio", "max-entries", "max-depth", "max-cert-bytes", "max-cert-extensions", "max-rsa-modulus-bits",
            "fixpoint-passes-per-method", "findings-per-scan", "trust-manager-instructions-per-method", "unit-memory-factor",
        )

        private fun fitsField(key: SettingKey, v: Long) = key.key !in intKeys || v <= Int.MAX_VALUE

        private fun build(v: Map<SettingKey, Long>, nonDefault: List<String>, thresholds: Thresholds): EngineSettings {
            fun i(k: SettingKey) = v.getValue(k).toInt()
            val limits = Limits(
                maxInflatedBytes = v.getValue(MAX_INFLATED), maxEntryBytes = v.getValue(MAX_ENTRY), maxDexBytes = v.getValue(MAX_DEX),
                maxCompressionRatio = i(MAX_RATIO), maxEntries = i(MAX_ENTRIES), maxDepth = i(MAX_DEPTH), maxPbMessages = v.getValue(MAX_PB),
                maxPoolStrings = v.getValue(MAX_POOL), maxCertBytes = i(CERT_BYTES), maxCertExtensions = i(CERT_EXT),
                maxRsaModulusBits = i(RSA_BITS), maxRsaPublicExponent = v.getValue(RSA_EXP),
                maxEqualStringPairs = v.getValue(EQUAL_PAIRS), maxTableEntries = v.getValue(TABLE_ENTRIES),
            )
            val budgets = Budgets(
                dexInstructionsPerUnit = v.getValue(DEX_INSN), constStepsPerMethod = v.getValue(CONST_STEPS),
                fixpointPassesPerMethod = i(FIXPOINT), asn1NodesPerObject = v.getValue(ASN1_OBJ), asn1NodesPerUnit = v.getValue(ASN1_UNIT),
                // A.5: the protobuf and string-pool budgets are the --max-pb-messages and --max-pool-strings limits.
                pbMessagesPerFile = v.getValue(MAX_PB), materialBytesPerEntry = v.getValue(MATERIAL), findingsPerScan = i(FINDINGS),
                stringsPerPool = v.getValue(MAX_POOL), elfLoadBytesPerElf = v.getValue(ELF),
                trustManagerInstructionsPerMethod = i(TRUST), spoolBytesTotal = v.getValue(SPOOL), unitMemoryFactor = i(UNIT_MEMORY),
            )
            val objects = ObjectLimits(
                rawFindingsPerUnit = i(RAW_PER_UNIT), occurrencesPerAsset = i(OCC), assetsPerInventory = i(ASSETS),
                componentsPerInventory = i(COMPONENTS), certificatesPerEntry = i(CERTS), nestedArchivesTotal = i(NESTED), diagnosticsTotal = i(DIAGS),
            )
            return EngineSettings(limits, budgets, objects, nonDefault, thresholds)
        }

        private const val KILO_SHIFT = 10
        private const val MEGA_SHIFT = 20
        private const val GIGA_SHIFT = 30
    }
}
