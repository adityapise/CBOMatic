package dev.cbomatic.analyzers.manifest

import com.android.aapt.Resources
import com.reandroid.arsc.chunk.TableBlock

/** Both resource tables without files. */
object TableFixtures {
    fun arsc(t: TableBlock): ResourceTable = ArscTable(t, "resources.arsc") { null }

    fun pb(t: Resources.ResourceTable): ResourceTable = PbTable(t) { null }
}
