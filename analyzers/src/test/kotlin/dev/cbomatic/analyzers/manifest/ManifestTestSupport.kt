package dev.cbomatic.analyzers.manifest

import dev.cbomatic.api.AnalyzerResult
import dev.cbomatic.fixtures.android.AabProtoBuilder
import dev.cbomatic.fixtures.android.AppSpec
import dev.cbomatic.fixtures.android.AxmlBuilder
import dev.cbomatic.fixtures.android.FakeContext
import dev.cbomatic.fixtures.android.MapArtifactView

object ManifestTestSupport {
    class Run(val result: AnalyzerResult, val set: ManifestSet, val ctx: FakeContext)

    fun run(view: MapArtifactView, ctx: FakeContext = FakeContext()): Run {
        val r = ctx.run(ManifestAnalyzer(), view).single()
        return Run(r, ctx.fact(ManifestAnalyzer.MANIFESTS)!!, ctx)
    }

    fun apk(spec: AppSpec = AppSpec()): MapArtifactView = MapArtifactView.apk(AxmlBuilder.apk(spec).zip.build())

    /** The same app as an AAB, with the resource IDs the APK table assigned. */
    fun aab(spec: AppSpec = AppSpec(), reverse: Boolean = false): MapArtifactView =
        MapArtifactView.aab(AabProtoBuilder.aab(spec, AxmlBuilder.apk(spec).ids, reverse).build())
}
