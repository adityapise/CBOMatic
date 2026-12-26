package dev.cbomatic.engine.runner

import java.nio.file.FileSystems
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.attribute.AclEntryFlag
import java.nio.file.attribute.AclFileAttributeView
import java.nio.file.attribute.PosixFilePermissions
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.io.TempDir
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class TempDirTest {
    @TempDir
    lateinit var root: Path

    private val posix = FileSystems.getDefault().supportedFileAttributeViews().contains("posix")

    @Test
    fun `Windows - the scan dir ACL has only the owner, inheritable`() {
        assumeTrue(!posix && System.getProperty("os.name").startsWith("Windows"))
        val dir = PrivateTempDirProvider(root).create()
        val view = Files.getFileAttributeView(dir, AclFileAttributeView::class.java, LinkOption.NOFOLLOW_LINKS)
        val acl = view.acl
        assertTrue(acl.isNotEmpty())
        assertTrue(acl.all { it.principal() == view.owner }, acl.toString())
        assertTrue(acl.all { AclEntryFlag.FILE_INHERIT in it.flags() && AclEntryFlag.DIRECTORY_INHERIT in it.flags() })
        val child = Files.writeString(dir.resolve("spill.zip"), "x")
        val childAcl = Files.getFileAttributeView(child, AclFileAttributeView::class.java).acl
        assertTrue(childAcl.all { it.principal() == view.owner }, "files inherit the owner-only ACL: $childAcl")
        assertTrue(TempDirSecurity.isOwnerOnly(dir))
    }

    @Test
    fun `POSIX - the scan dir is 700`() {
        assumeTrue(posix)
        val dir = PrivateTempDirProvider(root).create()
        assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(dir)))
        assertTrue(TempDirSecurity.isOwnerOnly(dir))
    }

    @Test
    fun `default base - LOCALAPPDATA on Windows, the system temp dir elsewhere`() {
        val win = PrivateTempDirProvider(env = { if (it == "LOCALAPPDATA") root.toString() else null }, windows = true)
        assertEquals(root.resolve("cbomatic").resolve("tmp"), win.base())
        assertEquals(Path.of(System.getProperty("java.io.tmpdir")), PrivateTempDirProvider(windows = false).base())
        assertEquals(root, PrivateTempDirProvider(override = root).base())
        assertEquals("CBM-E013", assertFailsWith<UsageException> { PrivateTempDirProvider(env = { null }, windows = true).base() }.code)
    }

    @Test
    fun `a base that cannot be created is CBM-E013`() {
        val file = Files.writeString(root.resolve("not-a-dir"), "x")
        assertEquals("CBM-E013", assertFailsWith<UsageException> { PrivateTempDirProvider(file.resolve("sub")).create() }.code)
    }

    @Test
    fun `each scan gets its own random dir and cleanup removes it`() {
        val p = PrivateTempDirProvider(root)
        val a = p.create()
        val b = p.create()
        assertTrue(a != b && a.fileName.toString().startsWith("cbomatic-"))
        Files.createDirectories(a.resolve("nested")).resolve("x.zip").also { Files.writeString(it, "x") }
        assertTrue(TempCleanup.delete(a))
        assertTrue(Files.notExists(a))
    }
}
