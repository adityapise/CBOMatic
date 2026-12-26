package dev.cbomatic.analyzers.fuzz

import com.code_intelligence.jazzer.junit.FuzzTest
import dev.cbomatic.analyzers.cert.CertLimits
import dev.cbomatic.analyzers.cert.CertParsing
import dev.cbomatic.analyzers.material.MaterialScanner
import dev.cbomatic.analyzers.material.Origin
import dev.cbomatic.analyzers.signing.KeyCheck
import dev.cbomatic.analyzers.signing.KeyLimits
import dev.cbomatic.analyzers.signing.SignerCerts
import dev.cbomatic.api.BudgetExceeded
import dev.cbomatic.fixtures.android.FakeContext

/**
 * §10 #13 ASN.1 sniffing: keystore headers, PEM, DER objects (certificates, public and private keys) in files, binaries
 * and text, and the signer-certificate checks. Bad input gives problem codes; only the unit budget may throw.
 */
class Asn1FuzzTest {
    @FuzzTest
    fun sniff(data: ByteArray) {
        accept { scanner("a.der").scan(data.copyOf()) }
        accept { scanner("a.bks").scan(data.copyOf()) }
        accept { scanner("a.so").scanBinary(data.copyOf(), 0, data.size, Origin.FILE, MaterialScanner.CODE_SHAPES) }
        accept { scanner("a.js").scanText(String(data, Charsets.ISO_8859_1), Origin.FILE, MaterialScanner.CODE_SHAPES) }

        val limits = FakeContext.DEFAULT_LIMITS
        KeyLimits.checkSpki(data, limits, ASN1_NODES)
        val certs = CertParsing.parse(data, CertLimits(limits.maxCertBytes, CERTIFICATES, ASN1_NODES)).certificates
        for (der in certs) {
            // SigningAnalyzer reads these facts from every certificate that passed the key limits.
            if (KeyLimits.checkCertificate(der, limits, ASN1_NODES) !is KeyCheck.Ok) continue
            SignerCerts.isDebug(der)
            SignerCerts.notAfter(der)
            SignerCerts.spki(der)
        }
    }

    private fun scanner(file: String) = MaterialScanner(FakeContext(budgetPerKind = UNIT_NODES), "fuzz", file, file)

    private inline fun accept(block: () -> Unit) {
        try {
            block()
        } catch (_: BudgetExceeded) {
            return
        }
    }

    private companion object {
        const val ASN1_NODES = 20_000L
        const val UNIT_NODES = 100_000L
        const val CERTIFICATES = 100
    }
}
