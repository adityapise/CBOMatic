package dev.cbomatic.api

import kotlin.test.Test
import kotlin.test.assertEquals

class SlugTest {
    @Test
    fun `lower-cases and replaces every run outside a-z0-9 with one dash`() {
        assertEquals("rsa-oaep-sha-256", BomRefs.slug("RSA/OAEP  (SHA-256)", "alg"))
    }

    @Test
    fun `trims dashes at both ends`() {
        assertEquals("aes", BomRefs.slug("--AES--", "alg"))
    }

    @Test
    fun `cuts to 40 characters and trims a dash left by the cut`() {
        val s = BomRefs.slug("a".repeat(39) + "-bbbb", "alg")
        assertEquals("a".repeat(39), s)
        assertEquals(40, BomRefs.slug("x".repeat(60), "alg").length)
    }

    @Test
    fun `non-ASCII letters become dashes and empty falls back`() {
        assertEquals("caf-key", BomRefs.slug("Café key", "alg"))
        assertEquals("pin", BomRefs.slug("₹₹₹", "pin"))
    }
}
