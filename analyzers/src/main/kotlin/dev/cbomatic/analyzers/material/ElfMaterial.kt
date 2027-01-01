package dev.cbomatic.analyzers.material

import dev.cbomatic.analyzers.native.ElfImage
import dev.cbomatic.analyzers.native.ElfStrings
import dev.cbomatic.analyzers.pin.PinLookup
import dev.cbomatic.api.AnalysisContext
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.OwnerHint
import dev.cbomatic.api.RawFinding

/**
 * Material in the read-only PT_LOAD data of one ELF file, `libapp.so` included (§5.5 row "ELF read-only data",
 * emergency cut E-2): PEM blocks, embedded DER objects, base64/hex strings of at least 64 characters (the §5.5 DEX
 * shapes) and OkHttp `sha256/` / `sha1/` pin strings. MEDIUM: no flow into a sink is known. The same
 * `elf-load-bytes-per-elf` budget as the native scan bounds the bytes read (P10 reader).
 */
public class ElfMaterial(private val ctx: AnalysisContext, private val shown: String, fileName: String, private val hint: String) {
    private val scanner = MaterialScanner(ctx, MaterialAnalyzer.ID, shown, fileName)
    private val pins = mutableListOf<Pair<PinString, Long?>>()

    public val problems: List<String> get() = scanner.problems

    public fun scan(bytes: ByteArray, image: ElfImage, maxBytes: Long): List<RawFinding> {
        val base = Origin(null, null, Confidence.MEDIUM, OwnerHint.NativeFile(hint))
        val (ranges, _) = ElfStrings.budgeted(image.readOnlyRanges, maxBytes)
        for (r in ranges) {
            val from = r.start.toInt()
            val to = r.end.toInt()
            // PEM keeps its line breaks, which end a printable string: the whole range is read as text for it.
            if (contains(bytes, from, to, PEM_START)) scanner.scanText(String(bytes, from, to - from, Charsets.ISO_8859_1), base.copy(offset = r.start), MaterialScanner.CODE_SHAPES)
            scanner.scanBinary(bytes, from, to, base.copy(offset = 0L), MaterialScanner.CODE_SHAPES)
        }
        ElfStrings.scan(bytes, image, maxBytes, minLength = MIN_PIN_CHARS) { offset, text ->
            PinStrings.find(text).forEach { pins += it to offset + it.offset }
            if (!PemReader.hasPem(text)) scanner.scanText(text, base.copy(offset = offset), MaterialScanner.CODE_SHAPES)
        }
        return scanner.findings + PinLookup.resolveAll(PinStrings.findings(pins, shown, SOURCE, MaterialAnalyzer.ID, OwnerHint.NativeFile(hint)), ctx.asOf)
    }

    private fun contains(b: ByteArray, from: Int, to: Int, needle: ByteArray): Boolean {
        var p = from
        while (p <= to - needle.size) {
            if (b[p] == needle[0] && needle.indices.all { b[p + it] == needle[it] }) return true
            p++
        }
        return false
    }

    public companion object {
        public const val SOURCE: String = "elf"

        /** The shortest pin string: `sha1/` + 27 characters + `=`. */
        private const val MIN_PIN_CHARS = 33
        private val PEM_START = "-----BEGIN ".toByteArray(Charsets.US_ASCII)
    }
}
