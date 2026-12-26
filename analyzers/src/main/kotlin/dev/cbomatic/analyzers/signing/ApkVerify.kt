package dev.cbomatic.analyzers.signing

import com.android.apksig.ApkVerifier
import com.android.apksig.apk.ApkFormatException
import com.android.apksig.util.DataSink
import com.android.apksig.util.DataSource
import java.io.IOException
import java.nio.ByteBuffer
import java.security.GeneralSecurityException

/** apksig's verdict on one APK; [v1Blocks] are the v1 signature block entry names apksig accepted. */
public class VerifyOutcome(
    public val verified: Boolean,
    public val v1: Boolean,
    public val v2: Boolean,
    public val v3: Boolean,
    public val v31: Boolean,
    /** apksig error count (issues only, never their text: §11.4). */
    public val errors: Int,
)

/**
 * apksig 9.5.3 over the container's raw bytes (§5.4). Called only after every signer key passed [KeyLimits].
 * Reads go through [RawDataSource], so the APK is never loaded whole.
 */
public object ApkVerify {
    public const val NOT_VERIFIED: String = "SIGNING-NOT-VERIFIED"

    /** Null when apksig could not read the APK at all. */
    public fun verify(raw: RawInput): VerifyOutcome? = try {
        val r = ApkVerifier.Builder(RawDataSource(raw, 0, raw.size)).build().verify()
        VerifyOutcome(r.isVerified, r.isVerifiedUsingV1Scheme, r.isVerifiedUsingV2Scheme, r.isVerifiedUsingV3Scheme,
            r.isVerifiedUsingV31Scheme, r.allErrors.size)
    } catch (_: IOException) {
        null
    } catch (_: ApkFormatException) {
        null
    } catch (_: GeneralSecurityException) {
        null
    } catch (_: RuntimeException) {
        // apksig throws unchecked exceptions on hostile input.
        null
    } catch (_: SigningBlockException) {
        null
    }
}

/** apksig [DataSource] over [RawInput] from [start], [length] bytes long. */
internal class RawDataSource(private val raw: RawInput, private val start: Long, private val length: Long) : DataSource {
    override fun size(): Long = length

    private fun check(offset: Long, size: Long) {
        if (offset < 0 || size < 0 || offset > length || size > length - offset) throw IndexOutOfBoundsException("range")
    }

    override fun feed(offset: Long, size: Long, sink: DataSink) {
        check(offset, size)
        var done = 0L
        while (done < size) {
            val n = minOf(CHUNK.toLong(), size - done).toInt()
            sink.consume(raw.readFully(start + offset + done, n), 0, n)
            done += n
        }
    }

    override fun getByteBuffer(offset: Long, size: Int): ByteBuffer {
        check(offset, size.toLong())
        return ByteBuffer.wrap(raw.readFully(start + offset, size))
    }

    override fun copyTo(offset: Long, size: Int, dest: ByteBuffer) {
        check(offset, size.toLong())
        dest.put(raw.readFully(start + offset, size))
    }

    override fun slice(offset: Long, size: Long): DataSource {
        check(offset, size)
        return RawDataSource(raw, start + offset, size)
    }

    private companion object {
        const val CHUNK = 1 shl 16
    }
}
