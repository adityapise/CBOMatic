package dev.cbomatic.api

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

/** C18: a protocol with named TLS groups is its own asset, so its groups never describe the default configuration. */
class NamedGroupIdentityTest {
    private fun tls(groups: List<String>?) = ProtocolProps("tls", "platform", null, null, null, null, groups, null, null, emptyList(), emptyList(), "platform")

    @Test
    fun `a protocol without named groups keeps its identity key, one with groups has another`() {
        val plain = IdentityKeys.of(tls(null))
        assertEquals("proto|tls|platform|platform-default|platform-default", plain)
        assertEquals("$plain|groups=x25519,x25519mlkem768", IdentityKeys.of(tls(listOf("x25519", "X25519MLKEM768"))))
        assertNotEquals(IdentityKeys.of(tls(listOf("x25519"))), IdentityKeys.of(tls(listOf("X25519MLKEM768"))))
    }

    @Test
    fun `a comma inside a name is not a list separator`() {
        assertNotEquals(IdentityKeys.of(tls(listOf("a,b"))), IdentityKeys.of(tls(listOf("a", "b"))))
        assertNotEquals(IdentityKeys.of(tls(listOf("a,b"))), IdentityKeys.of(tls(listOf("a%2Cb"))))
        // The other lists keep their keys: no bomRef of an earlier release changes.
        assertEquals("proto|tls|platform|a,b|platform-default", IdentityKeys.protocol("tls", "platform", listOf("a,b"), null))
    }

    @Test
    fun `long names are cut and registry names come first, so junk cannot hide the hybrid group`() {
        val junk = (1..11).map { "A%02d".format(it) + "x".repeat(4096) }
        val name = AssetNames.of(tls(junk + "X25519MLKEM768"), null)
        assertTrue(name.startsWith("TLS (groups set by the code: X25519MLKEM768, A01"), name)
        assertTrue(name.endsWith(" and 2 more)"), name)
        assertTrue("x".repeat(37) + "…, " in name && "x".repeat(38) !in name, name)
        val pair = "A".repeat(39) + "\uD83D\uDE00"
        assertEquals("TLS (groups set by the code: ${"A".repeat(39)}…)", AssetNames.of(tls(listOf(pair)), null))
    }

    @Test
    fun `the name says which groups the code sets`() {
        assertEquals("TLS", AssetNames.of(tls(null), null))
        assertEquals("TLS (groups set by the code: X25519MLKEM768, x25519)", AssetNames.of(tls(listOf("X25519MLKEM768", "x25519")), null))
        assertEquals("TLS (groups set by the code: not determined)", AssetNames.of(tls(listOf("runtime")), null))
        val many = (1..12).map { "g%02d".format(it) }
        assertEquals("TLS (groups set by the code: ${many.take(10).joinToString(", ")} and 2 more)", AssetNames.of(tls(many), null))
    }
}
