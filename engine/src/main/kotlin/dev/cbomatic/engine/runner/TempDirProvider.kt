package dev.cbomatic.engine.runner

import java.io.IOException
import java.nio.file.FileSystems
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.attribute.AclEntry
import java.nio.file.attribute.AclEntryFlag
import java.nio.file.attribute.AclEntryPermission
import java.nio.file.attribute.AclEntryType
import java.nio.file.attribute.AclFileAttributeView
import java.nio.file.attribute.PosixFileAttributeView
import java.nio.file.attribute.PosixFilePermission
import java.nio.file.attribute.PosixFilePermissions
import java.security.SecureRandom

/** Creates the private temp folder of one scan (§11.3). */
public fun interface TempDirProvider {
    public fun create(): Path
}

/**
 * The private scan temp dir (§11.3): under `--temp-dir`, else `%LOCALAPPDATA%\cbomatic\tmp` on Windows, else the
 * system temp dir; owner-only (Windows ACL with one inheritable owner entry, POSIX 700); read back after setting.
 * Cannot create or secure it → `CBM-E013`.
 */
public class PrivateTempDirProvider(
    private val override: Path? = null,
    private val env: (String) -> String? = System::getenv,
    private val windows: Boolean = System.getProperty("os.name").startsWith("Windows"),
) : TempDirProvider {
    /** The folder scan dirs are created in. */
    public fun base(): Path = override ?: if (windows) {
        val local = env("LOCALAPPDATA") ?: throw UsageException("CBM-E013", "LOCALAPPDATA is not set; use --temp-dir")
        Path.of(local, "cbomatic", "tmp")
    } else {
        Path.of(System.getProperty("java.io.tmpdir"))
    }

    override fun create(): Path {
        val base = base()
        try {
            Files.createDirectories(base)
            val name = "cbomatic-" + ByteArray(RANDOM_BYTES).also { random.nextBytes(it) }.joinToString("") { "%02x".format(it) }
            val posix = FileSystems.getDefault().supportedFileAttributeViews().contains("posix")
            val dir = if (posix) {
                Files.createDirectory(base.resolve(name), PosixFilePermissions.asFileAttribute(OWNER_ONLY))
            } else {
                Files.createDirectory(base.resolve(name)).also { secureAcl(it) }
            }
            if (!TempDirSecurity.isOwnerOnly(dir)) {
                TempCleanup.delete(dir)
                throw UsageException("CBM-E013", "temp folder could not be made private")
            }
            return dir
        } catch (e: IOException) {
            throw UsageException("CBM-E013", "temp folder could not be created")
        } catch (e: UnsupportedOperationException) {
            throw UsageException("CBM-E013", "temp folder could not be secured")
        }
    }

    private fun secureAcl(dir: Path) {
        val view = Files.getFileAttributeView(dir, AclFileAttributeView::class.java, LinkOption.NOFOLLOW_LINKS)
            ?: throw UnsupportedOperationException("no ACL view")
        val owner = view.owner
        val entry = AclEntry.newBuilder()
            .setType(AclEntryType.ALLOW)
            .setPrincipal(owner)
            .setPermissions(AclEntryPermission.entries.toSet())
            .setFlags(AclEntryFlag.FILE_INHERIT, AclEntryFlag.DIRECTORY_INHERIT)
            .build()
        view.acl = listOf(entry)
    }

    private companion object {
        const val RANDOM_BYTES = 12
        val random = SecureRandom()
        val OWNER_ONLY: Set<PosixFilePermission> = PosixFilePermissions.fromString("rwx------")
    }
}

/** Reads permissions back (§11.3; used by the provider and its tests). */
public object TempDirSecurity {
    public fun isOwnerOnly(dir: Path): Boolean {
        val posix = Files.getFileAttributeView(dir, PosixFileAttributeView::class.java, LinkOption.NOFOLLOW_LINKS)
        if (posix != null) {
            return Files.getPosixFilePermissions(dir, LinkOption.NOFOLLOW_LINKS) == PosixFilePermissions.fromString("rwx------")
        }
        val acl = Files.getFileAttributeView(dir, AclFileAttributeView::class.java, LinkOption.NOFOLLOW_LINKS) ?: return false
        val owner = acl.owner
        return acl.acl.isNotEmpty() && acl.acl.all { it.principal() == owner && it.type() == AclEntryType.ALLOW }
    }
}
